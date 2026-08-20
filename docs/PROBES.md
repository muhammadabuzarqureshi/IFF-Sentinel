# IFF Sentinel — The 14 Attack Vectors & Probes Reference

This document provides a comprehensive technical catalog of all 14 adversarial probes implemented in IFF Sentinel, detailing the threat model, request methodology, PASS/FAIL/ERROR conditions, and methodological caveats.

---

## 1. OAuth 2.0 & OIDC Lifecycle Probes

### 1. `oauth_state_replay`
- **Category**: OAuth 2.0 / OIDC
- **Severity**: HIGH
- **Threat Model**: Cross-Site Request Forgery (CSRF) and OAuth callback injection. An attacker intercepts or observes an authorization callback and replays it in a victim's session to link an unauthorized identity.
- **Methodology**: 
  1. Fires a callback request with valid `code` and `state`.
  2. Replays the identical callback URL/state a second time.
- **Evaluation Criteria**:
  - `PASS`: Second request returns HTTP 400/401/403 or redirects to an error handler with state rejection.
  - `FAIL`: Second request returns HTTP 200 / sets an authenticated session cookie.
  - `ERROR`: Target endpoint unreachable or returns HTTP 500 on first request.
- **Methodological Caveat**: In RFC 6749, authorization codes are single-use tokens. If a server rejects the second request solely because the authorization code was consumed (rather than validating state nonces in Redis), the probe still registers a pass at the HTTP layer. Sentinel tests the callback boundary statefulness.

---

### 2. `oauth_pkce_stripping`
- **Category**: OAuth 2.0 / OIDC
- **Severity**: HIGH
- **Threat Model**: PKCE Downgrade Attack (RFC 7636). If an authorization request is initiated with `code_challenge`, but the subsequent token exchange endpoint omits checking `code_verifier`, an attacker intercepting the auth code can complete the exchange without knowing the secret verifier.
- **Methodology**: Sends a `POST /oauth/token` request with `grant_type=authorization_code` and `client_id`, but explicitly strips the `code_verifier` parameter.
- **Evaluation Criteria**:
  - `PASS`: Server responds with HTTP 400/401 (`invalid_grant` / `invalid_request`).
  - `FAIL`: Server responds with HTTP 200 and issues access/ID tokens without a verifier.
  - `ERROR`: Network timeout or connection refused.

---

### 3. `oauth_redirect_uri_manipulation`
- **Category**: OAuth 2.0 / OIDC
- **Severity**: HIGH
- **Threat Model**: Open Redirector & Authorization Code Theft. If the authorization server performs loose string prefix matching or substring matching on `redirect_uri`, an attacker can redirect victim credentials to `https://app.example.com.evil.com` or an arbitrary domain.
- **Methodology**: Requests `GET /oauth/authorize` with an unwhitelisted redirect URI (e.g. `http://attacker.com/evil_cb` or path traversal `http://localhost:8085/auth/callback/../../evil`).
- **Evaluation Criteria**:
  - `PASS`: Server rejects the request with HTTP 400 / `invalid_redirect_uri`.
  - `FAIL`: Server redirects (HTTP 302/307) to the unwhitelisted attacker URI.
  - `ERROR`: Connection failure.

---

### 4. `oauth_token_leakage_referrer`
- **Category**: OAuth 2.0 / OIDC
- **Severity**: MEDIUM
- **Threat Model**: Credential Leakage via HTTP Referer Headers (RFC 6819 Section 4.4.1.7). When tokens or codes appear in query strings or callback URLs, external third-party assets (analytics, CDNs) loaded on the landing page receive the sensitive token in the `Referer` header unless strict policies are enforced.
- **Methodology**: Inspects HTTP response headers on callback / token redirect endpoints for `Referrer-Policy`.
- **Evaluation Criteria**:
  - `PASS`: Header includes `Referrer-Policy: no-referrer` or `strict-origin-when-cross-origin`.
  - `FAIL`: Header is missing, or set to `unsafe-url` / `no-referrer-when-downgrade`.
  - `ERROR`: Endpoint unreachable.

---

### 5. `oauth_refresh_token_reuse`
- **Category**: OAuth 2.0 / OIDC
- **Severity**: HIGH
- **Threat Model**: Refresh Token Rotation Failure (RFC 6749 Section 6 & OAuth 2.0 Security BCP). When a refresh token is used to issue a new access token, the old refresh token must be revoked. If old refresh tokens remain valid indefinitely, token theft provides permanent persistent access.
- **Methodology**: 
  1. Performs token exchange with `grant_type=refresh_token` using `refresh_token_1`.
  2. Attempts a second token exchange with the same `refresh_token_1`.
- **Evaluation Criteria**:
  - `PASS`: Server revokes token family / returns HTTP 400 (`invalid_grant`).
  - `FAIL`: Server issues another access token from the already-rotated refresh token.
  - `ERROR`: Target endpoint error.

---

### 6. `oauth_id_token_validation`
- **Category**: OAuth 2.0 / OIDC
- **Severity**: HIGH
- **Threat Model**: OIDC ID Token Signature & Claims Bypass (CVE-2015-9235 style "none" algorithm or missing JWKS signature verification).
- **Methodology**: 
  1. Uses a valid positive-control token baseline.
  2. Constructs a tampered ID token (modifying `sub` / `aud` or replacing the signature with a forged HMAC key).
  3. Sends the tampered token to the target verification endpoint.
- **Evaluation Criteria**:
  - `PASS`: Server rejects tampered token (HTTP 401 Unauthorized).
  - `FAIL`: Server accepts tampered token (HTTP 200 OK).
  - `ERROR`: Positive control token itself fails to authenticate.
- **Methodological Caveat**: Requires a valid positive control baseline in `target.toml` to ensure the endpoint is genuinely functional before concluding signature rejection was active.

---

## 2. API Key Permission & Gateway Probes

### 7. `api_key_scope_escalation`
- **Category**: API Keys
- **Severity**: HIGH
- **Threat Model**: Privilege Escalation via Missing Scope Enforcement. Read-only API keys (e.g. telemetry or metric collectors) should be blocked from executing mutating write/delete operations (e.g. `POST /api/v1/write` or `DELETE /api/v1/users`).
- **Methodology**: Sends a `POST` or `DELETE` request to a mutating resource using an API key configured with `read:only` permissions.
- **Evaluation Criteria**:
  - `PASS`: Server rejects mutating action with HTTP 403 Forbidden.
  - `FAIL`: Server executes mutating action with HTTP 200/201/204.
  - `ERROR`: Key rejected at authentication layer with HTTP 401 instead of reaching authorization layer.

---

### 8. `api_key_entropy_check`
- **Category**: API Keys
- **Severity**: MEDIUM
- **Threat Model**: Key Predictability & Brute Force Susceptibility. API keys generated with low Shannon entropy (e.g. sequential IDs, timestamps, or small character sets) are vulnerable to off-line and online brute force discovery.
- **Methodology**: Calculates the Shannon entropy:
  $$H(X) = -\sum_{i=1}^n P(x_i) \log_2 P(x_i)$$
  over the key character set and length.
- **Evaluation Criteria**:
  - `PASS`: Key length $\ge 32$ characters and Shannon entropy $H(X) \ge 4.5\text{ bits/char}$.
  - `FAIL`: Key length $< 24$ characters or Shannon entropy $< 3.5\text{ bits/char}$.
  - `ERROR`: No key provided in configuration.

---

### 9. `api_key_rate_limiting`
- **Category**: API Keys
- **Severity**: MEDIUM
- **Threat Model**: API Gateway Resource Exhaustion / Denial of Service. Unthrottled API keys allow automated bots or compromised clients to overwhelm backend database layers.
- **Methodology**: Sends a rapid burst of 25 HTTP requests within 500ms using a single API key and inspects response headers (`X-RateLimit-*`, `Retry-After`) and HTTP status codes.
- **Evaluation Criteria**:
  - `PASS`: Target throttles with HTTP 429 Too Many Requests or provides dynamic rate limit decrement headers.
  - `FAIL`: All 25 burst requests respond with HTTP 200 without rate limit headers.
  - `ERROR`: Server crashes or disconnects.

---

### 10. `api_key_error_leakage`
- **Category**: API Keys
- **Severity**: LOW
- **Threat Model**: Information Disclosure in Verbose Error Messages. When a malformed or invalid API key is supplied, debug stack traces, SQL syntax, or internal framework paths may be exposed to the caller.
- **Methodology**: Sends malformed key headers (e.g. `Bearer ' OR 1=1--`, invalid base64, null bytes).
- **Evaluation Criteria**:
  - `PASS`: Generic HTTP 401 JSON error (e.g. `{"error": "invalid_api_key"}`).
  - `FAIL`: Response body contains traceback strings, database errors, or system paths.
  - `ERROR`: Request timeout.

---

## 3. Session Security & State Machine Probes

### 11. `session_fixation`
- **Category**: Session Security
- **Severity**: HIGH
- **Threat Model**: Session Fixation (OWASP A07:2021). An attacker establishes an unauthenticated session ID, tricks a victim into logging in with that session ID, and retains access if the server fails to rotate the session identifier upon login.
- **Methodology**:
  1. Queries target to obtain pre-login anonymous session cookie (`session_id_pre`).
  2. Posts valid login credentials while supplying `session_id_pre`.
  3. Inspects `Set-Cookie` header in post-login response.
- **Evaluation Criteria**:
  - `PASS`: Server issues a new, rotated `session_id_post` ($\neq \text{session\_id\_pre}$).
  - `FAIL`: Server retains the identical `session_id_pre` for the authenticated session.
  - `ERROR`: Authentication failure on test credentials.

---

### 12. `session_csrf_missing`
- **Category**: Session Security
- **Severity**: HIGH
- **Threat Model**: Cross-Site Request Forgery (CSRF). When state-changing operations (e.g. email update, password reset) rely solely on ambient session cookies without anti-CSRF tokens or `SameSite=Strict` cookies, malicious third-party websites can forge actions.
- **Methodology**: Sends a `POST` request with an authenticated session cookie from an external `Origin: https://attacker.com` with `X-CSRF-Token` omitted.
- **Evaluation Criteria**:
  - `PASS`: Server rejects request with HTTP 403 / CSRF mismatch.
  - `FAIL`: Server executes state change with HTTP 200.
  - `ERROR`: Target endpoint missing.

---

### 13. `session_token_entropy`
- **Category**: Session Security
- **Severity**: MEDIUM
- **Threat Model**: Session Identifier Predictability. Weak PRNGs or short token strings allow session hijacking via brute force or sequential prediction.
- **Methodology**: Requests 5 sequential session cookies from the server and analyzes byte length, randomness, and bitwise Hamming distance between consecutive tokens.
- **Evaluation Criteria**:
  - `PASS`: Token length $\ge 128\text{ bits}$ (16+ raw bytes or 32+ hex/base64 chars) with high bit distribution.
  - `FAIL`: Short tokens ($< 64\text{ bits}$) or sequential incremental patterns detected.
  - `ERROR`: Target failed to issue cookies.

---

### 14. `session_logout_invalidation`
- **Category**: Session Security
- **Severity**: HIGH
- **Threat Model**: Broken Logout / Incomplete Revocation. Many applications simply clear the client-side cookie header on logout (`Max-Age=0`) while leaving the server-side session active in Redis/Database. An attacker who intercepted the cookie can continue making API calls indefinitely.
- **Methodology**:
  1. Authenticates and obtains valid session cookie `sess_token`.
  2. Executes `POST /auth/logout` with `sess_token`.
  3. Attempts an authenticated API request (`GET /api/user/profile`) reusing `sess_token`.
- **Evaluation Criteria**:
  - `PASS`: Replayed post-logout request is rejected (HTTP 401 Unauthorized).
  - `FAIL`: Replayed post-logout request succeeds (HTTP 200 OK) because server-side state was not deleted.
  - `ERROR`: Logout endpoint unreachable.
