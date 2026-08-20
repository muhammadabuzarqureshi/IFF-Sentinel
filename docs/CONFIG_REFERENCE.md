# IFF Sentinel — Target Configuration Schema Reference (`target.toml`)

The `target.toml` file instructs the Rust probe engine on where the target application is running, what endpoints to interrogate, and what test credentials/tokens to supply.

---

## 1. Schema Overview & Section Requirements

| Section | Required If | Purpose |
|---|---|---|
| **`[general]`** | **Always** | Target base URL, connection timeout, and metadata. |
| **`[oauth]`** | Testing OAuth 2.0 / OIDC probes | OAuth endpoints, client credentials, redirect URIs, and test tokens. |
| **`[api_key]`** | Testing API Key probes | Header formats, read-only/write test keys, and protected routes. |
| **`[session]`** | Testing Session security probes | Login/logout routes, session cookie names, and CSRF endpoints. |

---

## 2. Complete Annotated `target.toml` Example

```toml
# ==============================================================================
# IFF SENTINEL TARGET CONFIGURATION
# ==============================================================================

[general]
name = "J.A.R.V.I.S. AI System Auth Service"
target_url = "http://127.0.0.1:8085"
timeout_ms = 5000                   # Per-probe HTTP request timeout in milliseconds
git_ref = "5d0f265"                 # Optional git commit SHA or branch tag

# ------------------------------------------------------------------------------
# 1. OAuth 2.0 & OIDC Configuration
# ------------------------------------------------------------------------------
[oauth]
# Required for: oauth_redirect_uri_manipulation
authorize_url = "/oauth/authorize"

# Required for: oauth_pkce_stripping, oauth_refresh_token_reuse
token_url = "/oauth/token"

# Required for: oauth_state_replay, oauth_token_leakage_referrer
callback_url = "/oauth/callback"

# Standard Client Credentials & Scope
client_id = "jarvis_client_app_v2"
client_secret = "jarvis_client_secret_test_xyz"
redirect_uri = "http://127.0.0.1:8085/oauth/callback"
scopes = ["openid", "profile", "email"]

# Test Tokens & Grants
valid_code = "jarvis_auth_code_live_test_123"
valid_state = "jarvis_nonce_state_98765"
refresh_token = "jarvis_refresh_token_test_abc"

# Required for: oauth_id_token_validation (Positive Control Baseline)
# Must be a valid, unexpired JWT signed by the target OIDC provider
positive_control_id_token = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyXzEyMyIsImF1ZCI6ImphcnZpc19jbGllbnRfYXBwX3YyIiwiaXNzIjoiaHR0cDovLzEyNy4wLjAuMTo4MDg1In0.signature_here"

# ------------------------------------------------------------------------------
# 2. API Key Configuration
# ------------------------------------------------------------------------------
[api_key]
# Header name used by target API gateway (e.g. "X-API-Key" or "Authorization")
header_name = "X-API-Key"

# Key with restricted read-only permissions (Used for: api_key_scope_escalation, api_key_entropy_check)
read_only_key = "jarvis_ro_live_key_384729103847"

# Mutating endpoint that requires write privileges
protected_write_url = "/api/v1/data/mutate"

# Endpoint used for burst rate-limiting tests (Used for: api_key_rate_limiting)
rate_limit_url = "/api/v1/telemetry"

# Malformed / fuzzed key payload (Used for: api_key_error_leakage)
malformed_key = "jarvis_malformed_key_' OR 1=1--"

# ------------------------------------------------------------------------------
# 3. Session Security Configuration
# ------------------------------------------------------------------------------
[session]
# Endpoint accepting user credentials to initiate session (Used for: session_fixation)
login_url = "/auth/login"

# Endpoint revoking user session (Used for: session_logout_invalidation)
logout_url = "/auth/logout"

# Protected resource requiring active session cookie
protected_url = "/api/user/profile"

# State-changing endpoint requiring anti-CSRF token (Used for: session_csrf_missing)
csrf_url = "/api/user/settings"

# Test Account Credentials
valid_username = "security_auditor"
valid_password = "CorrectHorseBatteryStaple123!"

# Session Cookie Identifier Name
cookie_name = "jarvis_session_token"

# Anti-CSRF Header Name expected by backend
anti_csrf_header = "X-CSRF-Token"
```

---

## 3. Snippet Map Configuration (`config/snippet_map.json`)

To enable the AI layer to cite exact lines of code in remediation reports, `snippet_map.json` maps probe IDs to source files:

```json
{
  "oauth_state_replay": {
    "file": "jarvis_auth.py",
    "line_range": [45, 56]
  },
  "oauth_pkce_stripping": {
    "file": "jarvis_auth.py",
    "line_range": [59, 74]
  },
  "api_key_scope_escalation": {
    "file": "jarvis_auth.py",
    "line_range": [88, 95]
  },
  "session_logout_invalidation": {
    "file": "jarvis_auth.py",
    "line_range": [139, 146]
  }
}
```
