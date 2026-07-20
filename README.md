# OIDC Test Client

A minimal OIDC Relying Party for testing an IdP (e.g. Authgear) via the
standard Authorization Code + PKCE flow, using
[`openid-client`](https://github.com/panva/openid-client) — a
spec-compliant, widely used OIDC/OAuth2 client library.

## Setup

```sh
npm install
cp .env.example .env
```

Edit `.env`:

- `OIDC_ISSUER` — your Authgear app's issuer URL. Discovery is fetched from
  `<OIDC_ISSUER>/.well-known/openid-configuration`.
- `OIDC_CLIENT_ID` — from Authgear portal > Applications > your app.
- `OIDC_CLIENT_SECRET` — set this for a confidential/traditional web app
  client. Leave blank for a public (SPA/native, PKCE-only) client — the app
  auto-switches to `token_endpoint_auth_method=none` + PKCE.
- `OIDC_REDIRECT_URI` — must be registered on the client in Authgear.
  Defaults to `http://localhost:15001/callback`.
- `ALLOW_INSECURE_REQUESTS=true` — only needed if testing against a local
  `http://` Authgear instance (no TLS).

Register `http://localhost:15001/callback` (or your custom `PORT`/
`OIDC_REDIRECT_URI`) as an allowed Redirect URI on the Authgear client, and
`http://localhost:15001/` as a Post Logout Redirect URI if you want RP-initiated
logout to work.

## Run

```sh
npm start
```

Open http://localhost:15001, click **Log in**, authenticate with Authgear,
and you'll land back on a page showing the ID token claims, UserInfo
response, and raw token response — useful for verifying claims, scopes, and
token shape match what your library integration expects.

## Troubleshooting

- **`invalid_request: cannot issue access token`** — happens on a *public*
  client (no `OIDC_CLIENT_SECRET`) when the scope doesn't include
  `offline_access`. Authgear only issues an access token to a public client
  if the request also creates a session-backed offline grant, which
  `offline_access` triggers; confidential clients don't need it. Add
  `offline_access` to `OIDC_SCOPES` and make sure the client's allowed grant
  types include `refresh_token` in the Authgear portal.

## Changing config later

All IdP-specific values live in `.env` — no code changes needed to point
this at a different client, issuer, or client type. Restart `npm start`
after editing.
