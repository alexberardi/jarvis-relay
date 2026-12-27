# jarvis-relay

Internet-facing, stateless cloud relay for Jarvis self-hosted installations. It lets a
self-hosted Jarvis stack reach Expo's push infrastructure (and complete mobile OAuth)
without exposing the home network.

## Role

- **Expo push fan-out** — receives push requests from `jarvis-notifications` and forwards
  them to the [Expo Push API](https://exp.host/--/api/v2/push/send) for APNs / FCM delivery.
- **Household-JWT auth** — `/v1/send` requires an HS256 household JWT signed with
  `RELAY_JWT_SECRET`. Households self-register via `/v1/register` to mint a token.
- **Rate limiting** — in-memory per-household / per-token / burst limits with abuse
  escalation. No database; all state is in memory and resets on restart.
- **OAuth bounce** — `/oauth/bounce` 302-redirects provider callbacks to the app's custom
  scheme (e.g. `jarvis://auth-complete`), so self-hosted installs can use HTTPS redirect URIs.
  For a home's http(s) callback it first shows a confirm page ("Finish signing in to Jarvis
  at <host>?") and only the Continue button carries the code to the home.
- **OAuth token exchange** — `/oauth/token` exchanges PKCE codes and refreshes tokens for the
  Jarvis-owned Google and Microsoft apps, so no home holds a client secret. It requires the
  household JWT from `/v1/register` (as `/v1/send` does) and is rate-limited per IP and per
  household.

  **What this does not close:** `/v1/register` stays open (any caller can mint a household
  JWT), so an attacker can still start a sign-in with their own verifier and return URL and
  phish a user's consent through the Jarvis-owned app. The confirm page (the user sees the
  attacker's host) and the JWT plus per-household limit raise the bar; they do not close the gap.

See [CLAUDE.md](CLAUDE.md) for the full API surface, rate-limit tables, and architecture diagrams.

## Deploy

Runs on [Fly.io](https://fly.io) (see `fly.toml`):

```bash
fly deploy
```

Set the production secrets once (not committed):

```bash
fly secrets set RELAY_JWT_SECRET=... EXPO_ACCESS_TOKEN=...
```

## Local development

```bash
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"
cp .env.example .env   # fill in the values below
.venv/bin/uvicorn app.main:app --reload --port 8080
```

## Environment variables

See `.env.example` for the full list. Required:

| Variable | Purpose |
|----------|---------|
| `RELAY_JWT_SECRET` | Shared secret for signing / validating household JWTs (must match `jarvis-notifications`). |
| `EXPO_ACCESS_TOKEN` | Expo access token used to authenticate to the Expo Push API. |
| `GOOGLE_CLIENT_ID` / `GOOGLE_CLIENT_SECRET` | Jarvis-owned Google app; unset → `/oauth/token?provider=google` answers 503. |
| `MICROSOFT_CLIENT_ID` / `MICROSOFT_CLIENT_SECRET` | Jarvis-owned Microsoft app (authority `common`); unset → 503. |

Optional (rate limiting, alerting, port) are documented in `.env.example`.

## Testing

```bash
.venv/bin/pytest -v
```
