import 'dotenv/config'
import express from 'express'
import session from 'express-session'
import * as client from 'openid-client'

const {
  PORT = 5000,
  OIDC_ISSUER,
  OIDC_CLIENT_ID,
  OIDC_CLIENT_SECRET,
  OIDC_REDIRECT_URI,
  OIDC_SCOPES = 'openid profile email',
  OIDC_POST_LOGOUT_REDIRECT_URI,
  OIDC_END_SESSION_METHOD = 'GET',
  ALLOW_INSECURE_REQUESTS,
  SESSION_SECRET = 'change-me',
} = process.env

const endSessionMethod = OIDC_END_SESSION_METHOD.toUpperCase()
if (endSessionMethod !== 'GET' && endSessionMethod !== 'POST') {
  console.error(`OIDC_END_SESSION_METHOD must be "GET" or "POST", got "${OIDC_END_SESSION_METHOD}".`)
  process.exit(1)
}

if (!OIDC_ISSUER || !OIDC_CLIENT_ID) {
  console.error(
    'Missing OIDC_ISSUER and/or OIDC_CLIENT_ID.\n' +
      'Copy .env.example to .env and fill in your IdP details, then restart.',
  )
  process.exit(1)
}

const redirectUri = OIDC_REDIRECT_URI || `http://localhost:${PORT}/callback`
const postLogoutRedirectUri = OIDC_POST_LOGOUT_REDIRECT_URI || `http://localhost:${PORT}/`
const isPublicClient = !OIDC_CLIENT_SECRET

let oidcConfig

async function initOidc() {
  const discoveryOptions =
    ALLOW_INSECURE_REQUESTS === 'true' ? { execute: [client.allowInsecureRequests] } : undefined

  oidcConfig = await client.discovery(
    new URL(OIDC_ISSUER),
    OIDC_CLIENT_ID,
    isPublicClient ? undefined : OIDC_CLIENT_SECRET,
    isPublicClient ? client.None() : undefined,
    discoveryOptions,
  )

  console.log(`Discovered issuer: ${OIDC_ISSUER}`)
  console.log(`Client type: ${isPublicClient ? 'public (PKCE, no secret)' : 'confidential (client_secret)'}`)
  console.log(`Redirect URI: ${redirectUri}`)
}

const app = express()
app.set('trust proxy', true)
app.use(
  session({
    secret: SESSION_SECRET,
    resave: false,
    saveUninitialized: false,
  }),
)

function page(body) {
  return `<!doctype html>
<html>
<head>
<meta charset="utf-8">
<title>OIDC Test Client</title>
<style>
  body { font-family: system-ui, sans-serif; max-width: 860px; margin: 2rem auto; padding: 0 1rem; color: #1a1a1a; }
  pre { background: #f4f4f4; padding: 1rem; overflow-x: auto; border-radius: 6px; }
  a.button { display: inline-block; padding: 0.5rem 1rem; background: #1a1a1a; color: #fff; text-decoration: none; border-radius: 6px; }
  h1 { font-size: 1.4rem; }
  .meta { color: #666; font-size: 0.9rem; }
</style>
</head>
<body>
<h1>OIDC Test Client</h1>
<p class="meta">Issuer: <code>${OIDC_ISSUER}</code> &middot; Client: <code>${OIDC_CLIENT_ID}</code> &middot; Type: <code>${isPublicClient ? 'public (PKCE)' : 'confidential'}</code></p>
${body}
</body>
</html>`
}

app.get('/', (req, res) => {
  if (!req.session.tokens) {
    res.send(page('<p><a class="button" href="/login">Log in</a></p>'))
    return
  }

  const { tokens, claims, userinfo } = req.session
  res.send(
    page(`
      <p><a class="button" href="/logout">Log out</a></p>
      <h2>ID Token Claims</h2>
      <pre>${escapeHtml(JSON.stringify(claims, null, 2))}</pre>
      <h2>UserInfo Endpoint Response</h2>
      <pre>${escapeHtml(JSON.stringify(userinfo, null, 2))}</pre>
      <h2>Raw Token Response</h2>
      <pre>${escapeHtml(JSON.stringify(tokens, null, 2))}</pre>
    `),
  )
})

app.get('/login', async (req, res, next) => {
  try {
    const codeVerifier = client.randomPKCECodeVerifier()
    const codeChallenge = await client.calculatePKCECodeChallenge(codeVerifier)
    const nonce = client.randomNonce()

    const parameters = {
      redirect_uri: redirectUri,
      scope: OIDC_SCOPES,
      code_challenge: codeChallenge,
      code_challenge_method: 'S256',
      nonce,
    }

    let state
    if (!oidcConfig.serverMetadata().supportsPKCE()) {
      state = client.randomState()
      parameters.state = state
    }

    req.session.oidc = { codeVerifier, nonce, state }
    const redirectTo = client.buildAuthorizationUrl(oidcConfig, parameters)
    res.redirect(redirectTo.href)
  } catch (err) {
    next(err)
  }
})

app.get('/callback', async (req, res) => {
  try {
    const saved = req.session.oidc || {}
    const currentUrl = new URL(req.originalUrl, `${req.protocol}://${req.get('host')}`)

    const tokens = await client.authorizationCodeGrant(oidcConfig, currentUrl, {
      pkceCodeVerifier: saved.codeVerifier,
      expectedNonce: saved.nonce,
      expectedState: saved.state,
    })

    const claims = tokens.claims()
    let userinfo
    try {
      userinfo = await client.fetchUserInfo(oidcConfig, tokens.access_token, claims.sub)
    } catch (err) {
      userinfo = { error: err.message }
    }

    delete req.session.oidc
    req.session.tokens = tokens
    req.session.claims = claims
    req.session.userinfo = userinfo
    res.redirect('/')
  } catch (err) {
    res.status(500).send(page(`<h2>Callback error</h2><pre>${escapeHtml(formatOidcError(err))}</pre>`))
  }
})

function formatOidcError(err) {
  const parts = [err.stack || String(err)]
  if (err.error || err.error_description || err.status || err.cause) {
    parts.push('\n--- OAuth error response ---')
    if (err.status) parts.push(`HTTP status: ${err.status}`)
    if (err.error) parts.push(`error: ${err.error}`)
    if (err.error_description) parts.push(`error_description: ${err.error_description}`)
    if (err.error_uri) parts.push(`error_uri: ${err.error_uri}`)
    if (err.cause && typeof err.cause === 'object') {
      parts.push(`response body: ${JSON.stringify(err.cause, null, 2)}`)
    }
  }
  return parts.join('\n')
}

app.get('/logout', (req, res) => {
  const idToken = req.session.tokens?.id_token
  req.session.destroy(() => {})

  if (!idToken || !oidcConfig.serverMetadata().end_session_endpoint) {
    res.redirect('/')
    return
  }

  const endSessionUrl = client.buildEndSessionUrl(oidcConfig, {
    id_token_hint: idToken,
    post_logout_redirect_uri: postLogoutRedirectUri,
  })

  if (endSessionMethod === 'POST') {
    const action = `${endSessionUrl.origin}${endSessionUrl.pathname}`
    const inputs = [...endSessionUrl.searchParams.entries()]
      .map(([name, value]) => `<input type="hidden" name="${escapeHtml(name)}" value="${escapeHtml(value)}">`)
      .join('\n')
    res.send(`<!doctype html>
<html>
<body onload="document.forms[0].submit()">
<form method="POST" action="${escapeHtml(action)}">
${inputs}
<noscript><button type="submit">Log out</button></noscript>
</form>
</body>
</html>`)
  } else {
    res.redirect(endSessionUrl.href)
  }
})

function escapeHtml(str) {
  return str.replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c])
}

initOidc()
  .then(() => {
    app.listen(PORT, () => {
      console.log(`\nOIDC test client running at http://localhost:${PORT}`)
    })
  })
  .catch((err) => {
    console.error('OIDC discovery failed. Check OIDC_ISSUER and ALLOW_INSECURE_REQUESTS in .env.\n', err)
    process.exit(1)
  })
