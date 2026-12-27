"""Jarvis Relay — stateless Expo Push proxy + OAuth bounce."""

import base64
import hashlib
import html
import json
import logging
import time
from contextlib import asynccontextmanager
from urllib.parse import parse_qs, parse_qsl, urlencode, urlparse

import httpx
import jwt as jwt_lib
from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from pydantic import BaseModel, Field

from app.alert_service import send_alert
from app.auth import validate_household_jwt
from app.config import get_settings
from app.expo_client import forward_to_expo
from app.rate_limiter import rate_limiter

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Request / Response models
# ---------------------------------------------------------------------------

class SendRequest(BaseModel):
    tokens: list[str] = Field(..., min_length=1)
    title: str
    body: str
    data: dict = Field(default_factory=dict)
    priority: str = "high"


class SendResponse(BaseModel):
    status: str
    results: list[dict]


# Allow any printable string; we accept caller-provided household_ids verbatim
# since the relay has no central registry. UUID-ish length cap prevents abuse.
class RegisterRequest(BaseModel):
    household_id: str = Field(..., min_length=1, max_length=128)


class RegisterResponse(BaseModel):
    household_id: str
    jwt: str
    expires_at: int


# ---------------------------------------------------------------------------
# Lifespan
# ---------------------------------------------------------------------------

@asynccontextmanager
async def lifespan(_app: FastAPI):
    settings = get_settings()
    logger.info(
        "Relay starting — household limit %d/hr, token limit %d/hr, burst %d/s",
        settings.rate_limit_per_household_per_hour,
        settings.rate_limit_per_token_per_hour,
        settings.rate_limit_burst_per_second,
    )
    yield


# ---------------------------------------------------------------------------
# App
# ---------------------------------------------------------------------------

app = FastAPI(title="jarvis-relay", lifespan=lifespan)

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")


class _RedactBounceQuery(logging.Filter):
    """Keep OAuth codes out of uvicorn's access log: drop /oauth/bounce's query."""

    def filter(self, record: logging.LogRecord) -> bool:
        args = record.args
        if isinstance(args, tuple) and len(args) > 2 and str(args[2]).startswith("/oauth/bounce?"):
            record.args = (*args[:2], "/oauth/bounce?[redacted]", *args[3:])
        return True


logging.getLogger("uvicorn.access").addFilter(_RedactBounceQuery())


# ---------------------------------------------------------------------------
# Health
# ---------------------------------------------------------------------------

@app.get("/health")
async def health():
    return {"status": "ok", "service": "jarvis-relay"}


# ---------------------------------------------------------------------------
# OAuth bounce — redirects provider callback to mobile app custom scheme
# ---------------------------------------------------------------------------

# Custom schemes allowed for the mobile app bounce.
_ALLOWED_SCHEMES = {"jarvis", "exp", "myapp"}
# A home's Jarvis (public https URL or LAN http URL) is also a valid target.
# Any http(s) host is accepted, so a code never goes there straight away: the
# user confirms the host on a page first (_confirm_page), and /oauth/token only
# answers a registered household's JWT. Registration is open, so this raises the
# bar on consent phishing rather than closing it (see README).
_WEB_SCHEMES = {"http", "https"}
# jarvisd's state is base64 of {"t": csrf, "r": url}; real ones are ~200 chars.
_MAX_STATE_LEN = 2048


def _bad_state(detail: str) -> HTTPException:
    return HTTPException(status_code=400, detail=detail)


def decode_oauth_state(raw_state: str) -> tuple[str, str]:
    """Decode a base64url-encoded OAuth state parameter.

    Expected JSON format: {"t": "<csrf_token>", "r": "<redirect_uri>"}

    Returns (csrf_token, redirect_uri).
    Raises HTTPException on invalid format.
    """
    if len(raw_state) > _MAX_STATE_LEN:
        raise _bad_state("Invalid state parameter: too long")
    try:
        # Add padding if needed (jarvisd sends unpadded RawURLEncoding)
        padded = raw_state + "=" * (-len(raw_state) % 4)
        payload = json.loads(base64.urlsafe_b64decode(padded))
        csrf = payload["t"]
        redirect_uri = payload["r"]
    except (json.JSONDecodeError, KeyError, ValueError, TypeError) as exc:
        raise _bad_state(
            "Invalid state parameter: expected base64url JSON with 't' and 'r' keys"
        ) from exc
    if not isinstance(csrf, str) or not isinstance(redirect_uri, str):
        raise _bad_state("Invalid state parameter: 't' and 'r' must be strings")

    try:
        parsed = urlparse(redirect_uri)
        host = parsed.hostname
    except ValueError as exc:  # e.g. an unclosed IPv6 bracket
        raise _bad_state("Redirect URI is not a valid URL") from exc
    scheme = parsed.scheme.lower()
    if scheme in _WEB_SCHEMES:
        if (
            not host
            or parsed.username is not None
            or parsed.fragment
            or "#" in redirect_uri
            or any(c.isspace() or ord(c) < 0x20 or ord(c) == 0x7F for c in redirect_uri)
        ):
            raise _bad_state("Redirect URI must be a plain http(s) URL with a host")
    elif scheme not in _ALLOWED_SCHEMES:
        raise _bad_state(
            f"Scheme '{parsed.scheme or 'empty'}' not in allowed list: "
            f"{sorted(_ALLOWED_SCHEMES | _WEB_SCHEMES)}"
        )

    return csrf, redirect_uri


_CONFIRM_CSS = (
    "body{font-family:system-ui,sans-serif;max-width:32rem;margin:3rem auto;padding:0 1rem}"
    ".host{font-size:2rem;font-weight:700;word-break:break-all}"
    "button{font-size:1.2rem;padding:.6rem 1.6rem}"
)
_CONFIRM_HEADERS = {
    # No script at all; the one inline style is pinned by its hash.
    "Content-Security-Policy": (
        "default-src 'none'; style-src 'sha256-"
        + base64.b64encode(hashlib.sha256(_CONFIRM_CSS.encode()).digest()).decode()
        + "'; frame-ancestors 'none'; base-uri 'none'"
    ),
    "Cache-Control": "no-store",
    "Pragma": "no-cache",
    "Referrer-Policy": "no-referrer",  # the page's own URL holds the code
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
}


def _confirm_page(target, params: dict[str, str]) -> HTMLResponse:
    """'Finish signing in to Jarvis at <host>?' with a Continue form to the home.

    A GET form (jarvisd's callback is a GET) drops the action's query, so the
    target's own query rides along as hidden fields; the code is only ever a
    form field, never a link.
    """
    fields = [*parse_qsl(target.query, keep_blank_values=True), *params.items()]
    inputs = "".join(
        f'<input type="hidden" name="{html.escape(k)}" value="{html.escape(v)}">' for k, v in fields
    )
    action = target._replace(query="", fragment="").geturl()
    page = (
        '<!doctype html><html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        f"<title>Finish signing in to Jarvis</title><style>{_CONFIRM_CSS}</style></head><body>"
        f'<p>Finish signing in to Jarvis at</p><p class="host">{html.escape(target.netloc)}</p>'
        f'<form method="get" action="{html.escape(action)}">{inputs}'
        "<button type=\"submit\">Continue</button></form>"
        "<p>Not you? Close this page; nothing was shared.</p></body></html>"
    )
    return HTMLResponse(page, headers=_CONFIRM_HEADERS)


@app.get("/oauth/bounce")
async def oauth_bounce(
    state: str = Query(...),
    code: str | None = Query(None),
    error: str | None = Query(None),
    error_description: str | None = Query(None),
):
    """Bounce an OAuth callback to a client app or a home's Jarvis.

    Google (and other providers) require an HTTPS redirect URI. This endpoint
    receives the callback, extracts the real redirect URI and CSRF token from
    the base64url-encoded state, then 302-redirects to the app's custom scheme
    or to the home's http(s) callback URL.

    State format: base64url({"t": "<csrf_token>", "r": "<redirect_uri>"})

    No tokens are exchanged here — just the auth code (or the provider's error
    and error_description, e.g. a refused consent) is forwarded. The caller
    exchanges the code (for the Jarvis-owned apps, via POST /oauth/token).
    """
    csrf_token, redirect_uri = decode_oauth_state(state)
    if code is not None:
        params = urlencode({"code": code, "state": csrf_token})
    elif error is not None:
        fwd = {"error": error}
        if error_description is not None:
            fwd["error_description"] = error_description
        params = urlencode({**fwd, "state": csrf_token})
    else:
        raise HTTPException(status_code=400, detail="Missing code or error")

    parsed = urlparse(redirect_uri)
    logger.info("OAuth bounce: %s → %s", parsed.scheme, parsed.hostname or "-")
    if code is not None and parsed.scheme.lower() in _WEB_SCHEMES:
        return _confirm_page(parsed, {"code": code, "state": csrf_token})

    # Append params to redirect URI (handle existing query string)
    separator = "&" if "?" in redirect_uri else "?"
    target = f"{redirect_uri}{separator}{params}"
    return RedirectResponse(url=target, status_code=302)


# ---------------------------------------------------------------------------
# OAuth token exchange — the relay holds the Jarvis-owned apps' client secrets
# ---------------------------------------------------------------------------

GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token"
MICROSOFT_TOKEN_URL = "https://login.microsoftonline.com/common/oauth2/v2.0/token"
_TOKEN_URLS = {"google": GOOGLE_TOKEN_URL, "microsoft": MICROSOFT_TOKEN_URL}
_NO_STORE = {"Cache-Control": "no-store", "Pragma": "no-cache"}


def _oauth_error(status: int, error: str, description: str | None = None) -> JSONResponse:
    content = {"error": error}
    if description:
        content["error_description"] = description
    return JSONResponse(status_code=status, content=content, headers=_NO_STORE)


def _provider_client(provider: str | None) -> tuple[str, str] | JSONResponse:
    """Return (client_id, client_secret) for a provider, or the error response."""
    if provider not in _TOKEN_URLS:
        return _oauth_error(400, "invalid_request", "provider must be google or microsoft")
    settings = get_settings()
    client_id = getattr(settings, f"{provider}_client_id")
    client_secret = getattr(settings, f"{provider}_client_secret")
    if not client_id or not client_secret:
        return _oauth_error(503, "not configured", f"{provider} is not configured on this relay")
    return client_id, client_secret


@app.get("/oauth/token")
async def oauth_token_probe(provider: str | None = None):
    """Liveness probe jarvisd uses before offering "Continue with <provider>"."""
    creds = _provider_client(provider)
    if isinstance(creds, JSONResponse):
        return creds
    return {"provider": provider, "configured": True}


def _token_household(
    authorization: str | None = Header(None),
    x_household_id: str | None = Header(None, alias="X-Household-Id"),
) -> str:
    """The /v1/send household JWT check, but a missing header is a 401, not a 422."""
    if not authorization or not x_household_id:
        raise HTTPException(status_code=401, detail="Household JWT required (POST /v1/register)")
    return validate_household_jwt(authorization, x_household_id)


@app.post("/oauth/token")
async def oauth_token(
    request: Request,
    provider: str | None = None,
    household_id: str = Depends(_token_household),
):
    """Exchange a code (PKCE) or refresh a token with Google or Microsoft.

    Called by jarvisd through golang.org/x/oauth2: provider in the query,
    form-encoded body (grant_type, code, code_verifier, redirect_uri |
    refresh_token, client_id). Returns the provider's token JSON as is.
    Never log codes, tokens or secrets: only provider, grant and status.
    """
    # Per IP and per household (prefixed so a household id can't share an IP's bucket).
    keys = (_client_ip(request), f"household:{household_id}")
    if not all(rate_limiter.check_oauth_token_limit(k) for k in keys):
        return _oauth_error(429, "rate_limited", "Token rate limit exceeded")
    for k in keys:
        rate_limiter.record_oauth_token(k)

    creds = _provider_client(provider)
    if isinstance(creds, JSONResponse):
        return creds
    client_id, client_secret = creds

    # Form body without python-multipart; the body is small (capped by the proxy).
    form = {k: v[0] for k, v in parse_qs((await request.body()).decode("utf-8", "replace")).items()}
    grant = form.get("grant_type", "")
    if grant == "authorization_code":
        missing = [f for f in ("code", "code_verifier", "redirect_uri") if not form.get(f)]
        if missing:
            # PKCE is required: an intercepted bounce code is useless without the verifier.
            return _oauth_error(400, "invalid_request", f"missing {', '.join(missing)}")
        fields = ("code", "code_verifier", "redirect_uri")
    elif grant == "refresh_token":
        if not form.get("refresh_token"):
            return _oauth_error(400, "invalid_request", "missing refresh_token")
        fields = ("refresh_token",)
    else:
        return _oauth_error(400, "unsupported_grant_type")

    # The caller's client_id is ignored: the relay only ever speaks for its own app.
    upstream_body = {"grant_type": grant, **{f: form[f] for f in fields},
                     "client_id": client_id, "client_secret": client_secret}
    try:
        async with httpx.AsyncClient(timeout=15.0) as http:
            upstream = await http.post(
                _TOKEN_URLS[provider], data=upstream_body, headers={"Accept": "application/json"}
            )
        content = upstream.json()
    except (httpx.HTTPError, ValueError) as exc:
        logger.warning("oauth token: provider=%s grant=%s failed (%s)", provider, grant, type(exc).__name__)
        return _oauth_error(502, "temporarily_unavailable", "provider unreachable")

    logger.info("oauth token: provider=%s grant=%s status=%d", provider, grant, upstream.status_code)
    if upstream.status_code >= 500:
        return _oauth_error(502, "temporarily_unavailable", "provider error")
    return JSONResponse(status_code=upstream.status_code, content=content, headers=_NO_STORE)


# ---------------------------------------------------------------------------
# Register endpoint — mints household JWTs for self-hosted installs
# ---------------------------------------------------------------------------

def _client_ip(request: Request) -> str:
    """Best-effort caller IP for per-IP rate limiting (not auth).

    Behind Fly.io the authoritative client IP is the ``Fly-Client-IP`` header,
    set by Fly's edge from the real connection — a caller cannot forge it. Fall
    back to the RIGHT-MOST ``X-Forwarded-For`` entry: proxies append the address
    they received the connection from, so the right-most hop is the one added by
    our trusted proxy. Never trust the LEFT-MOST entry — it is fully
    caller-controlled, so keying the limiter off it lets a single client mint a
    fresh bucket per request and flood us into an OOM. Socket peer is the last
    resort for direct/local connections.
    """
    fly_ip = request.headers.get("fly-client-ip")
    if fly_ip and fly_ip.strip():
        return fly_ip.strip()
    xff = request.headers.get("x-forwarded-for")
    if xff:
        hops = [p.strip() for p in xff.split(",") if p.strip()]
        if hops:
            return hops[-1]
    return request.client.host if request.client else "unknown"


def _mint_household_jwt(household_id: str) -> tuple[str, int]:
    """Mint an HS256 household JWT. Returns (jwt, exp_unix_seconds)."""
    settings = get_settings()
    if not settings.relay_jwt_secret:
        raise HTTPException(status_code=500, detail="Relay JWT secret not configured")
    exp = int(time.time()) + settings.household_jwt_ttl_seconds
    token = jwt_lib.encode(
        {"household_id": household_id, "exp": exp},
        settings.relay_jwt_secret,
        algorithm="HS256",
    )
    return token, exp


@app.post("/v1/register", response_model=RegisterResponse)
async def register_household(req: RegisterRequest, request: Request):
    """Mint a household JWT for a self-hosted install.

    Open endpoint — there's no central registry of household_ids, so we accept
    whatever the caller provides (typically a UUID generated by jarvis-auth at
    first-boot). Per-IP rate limited to prevent abuse. The returned JWT is
    long-lived; the caller is expected to cache it.
    """
    ip = _client_ip(request)
    if not rate_limiter.check_register_limit(ip):
        raise HTTPException(status_code=429, detail="Register rate limit exceeded")

    token, exp = _mint_household_jwt(req.household_id)
    rate_limiter.record_register(ip)
    logger.info("Minted household JWT for %s (ip=%s, exp=%d)", req.household_id, ip, exp)
    return RegisterResponse(household_id=req.household_id, jwt=token, expires_at=exp)


# ---------------------------------------------------------------------------
# Send endpoint
# ---------------------------------------------------------------------------

@app.post("/v1/send", response_model=SendResponse)
async def send_push(
    req: SendRequest,
    household_id: str = Depends(validate_household_jwt),
):
    settings = get_settings()

    # 1. Check suspension
    if rate_limiter.check_suspended(household_id):
        raise HTTPException(status_code=429, detail="Household temporarily suspended")

    # 2. Check burst limit
    if not rate_limiter.check_burst_limit(household_id, len(req.tokens)):
        _record_and_alert(household_id, settings)
        raise HTTPException(status_code=429, detail="Burst rate limit exceeded")

    # 3. Check household hourly limit
    if not rate_limiter.check_household_limit(household_id, len(req.tokens)):
        _record_and_alert(household_id, settings)
        raise HTTPException(status_code=429, detail="Household rate limit exceeded")

    # 4. Filter per-token over-limit tokens
    over_limit = rate_limiter.get_tokens_over_limit(req.tokens)
    allowed_tokens = [t for t in req.tokens if t not in over_limit]

    if not allowed_tokens:
        _record_and_alert(household_id, settings)
        raise HTTPException(status_code=429, detail="All tokens over rate limit")

    # 5. Forward to Expo
    results = await forward_to_expo(
        tokens=allowed_tokens,
        title=req.title,
        body=req.body,
        data=req.data,
        priority=req.priority,
    )

    # 6. Add skipped tokens to results
    for token in over_limit:
        results.append({"token": token, "status": "skipped", "reason": "token_rate_limited"})

    # 7. Record successful request
    rate_limiter.record_request(household_id, allowed_tokens)

    return SendResponse(status="ok", results=results)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _record_and_alert(household_id: str, settings) -> None:
    """Record a 429 hit and send alert if threshold reached."""
    consecutive = rate_limiter.record_rate_limit_hit(household_id)

    if consecutive >= settings.consecutive_429_suspend_threshold:
        level = "critical"
    elif consecutive >= settings.consecutive_429_alert_threshold * 2:
        level = "error"
    elif consecutive >= settings.consecutive_429_alert_threshold:
        level = "warn"
    else:
        return

    # Fire-and-forget — don't await in the request path to avoid slowing response
    import asyncio
    asyncio.ensure_future(send_alert(household_id, consecutive, level))


# ---------------------------------------------------------------------------
# Global exception handler
# ---------------------------------------------------------------------------

@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception):
    logger.error("Unhandled error: %s", exc, exc_info=True)
    return JSONResponse(status_code=500, content={"detail": "Internal server error"})
