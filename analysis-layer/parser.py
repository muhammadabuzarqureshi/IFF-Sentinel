import json
import re
from typing import Any, Dict, Optional, Tuple


def strip_markdown_fences(text: str) -> str:
    """Strips markdown code fences (```json ... ``` or ``` ... ```) and leading/trailing whitespace."""
    cleaned = text.strip()
    # Match ```json ... ``` or ``` ... ```
    pattern = r"^```(?:json)?\s*\n?(.*?)\n?```$"
    match = re.search(pattern, cleaned, re.DOTALL | re.IGNORECASE)
    if match:
        cleaned = match.group(1).strip()
    return cleaned


def parse_finding_json(raw_text: str) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    """Defensively parses model output into finding dictionary.

    Returns (finding_dict, None) on success, or (None, error_message) on failure.
    """
    stripped = strip_markdown_fences(raw_text)
    if not stripped:
        return None, "Empty response received from model"

    try:
        data = json.loads(stripped)
    except Exception as e:
        # Attempt fallback regex extraction if surrounded by stray text
        json_match = re.search(r"(\{.*\})", stripped, re.DOTALL)
        if json_match:
            try:
                data = json.loads(json_match.group(1))
            except Exception:
                return None, f"JSON decode error: {e}"
        else:
            return None, f"JSON decode error: {e}"

    if not isinstance(data, dict):
        return None, "Decoded JSON is not an object"

    # Validate required fields
    title = data.get("title")
    explanation = data.get("explanation")
    recommendation = data.get("recommendation")

    if not title or not isinstance(title, str):
        return None, "Missing or invalid 'title' field in model JSON"
    if not explanation or not isinstance(explanation, str):
        return None, "Missing or invalid 'explanation' field in model JSON"
    if not recommendation or not isinstance(recommendation, str):
        return None, "Missing or invalid 'recommendation' field in model JSON"

    return {
        "title": title.strip(),
        "explanation": explanation.strip(),
        "recommendation": recommendation.strip(),
    }, None


PROBE_DOMAIN_KNOWLEDGE: Dict[str, Dict[str, str]] = {
    "oauth_state_replay": {
        "title": "OAuth State Parameter Replay Vulnerability",
        "explanation": "The authorization server accepts replayed callback requests containing previously used state or authorization codes. An adversary who intercepts a victim's callback parameters can replay them to bind their own session to the victim's account.",
        "recommendation": "Enforce single-use validation on authorization codes and associate state parameters with short-lived server-side session nonce caches that are immediately invalidated upon consumption.",
    },
    "oauth_pkce_stripping": {
        "title": "PKCE Code Verifier Stripping Bypass",
        "explanation": "The token exchange endpoint processes authorization code grants without verifying the PKCE code_verifier. An attacker intercepting an authorization code can perform the exchange directly without possessing the original cryptographic secret.",
        "recommendation": "Require the code_verifier parameter on all authorization_code grant requests and compute SHA256(code_verifier) == code_challenge prior to issuing tokens.",
    },
    "oauth_redirect_uri_manipulation": {
        "title": "Unregistered OAuth Redirect URI Acceptance",
        "explanation": "The authorization server redirects user agents to unregistered, attacker-controlled redirect URIs. This allows attackers to steal authorization codes and tokens via open redirectors or domain impersonation.",
        "recommendation": "Enforce strict, exact-string matching of redirect_uri against the client's pre-registered URI whitelist. Reject wildcards, regexes, and prefix matches.",
    },
    "oauth_token_leakage_referrer": {
        "title": "OAuth Token Exposure via Referer Header Leakage",
        "explanation": "Sensitive token material is transmitted in URL query or hash fragments on landing pages lacking strict Referrer-Policy headers. Outbound HTTP requests to external third-party assets leak active tokens via HTTP Referer headers.",
        "recommendation": "Configure response headers with 'Referrer-Policy: no-referrer' or 'strict-origin-when-cross-origin', and transmit token material via secure POST bodies or HTTP-only cookies rather than URL query parameters.",
    },
    "oauth_refresh_token_reuse": {
        "title": "Stale Refresh Token Replay / Missing Rotation Invalidation",
        "explanation": "The token endpoint allows reuse of previously rotated refresh tokens. If a refresh token is leaked or intercepted, an attacker can maintain persistent unauthorized access without detection.",
        "recommendation": "Implement strict refresh token rotation (RTR) where every refresh exchange invalidates the prior token, and any replay of an expired refresh token triggers immediate revocation of the entire token family.",
    },
    "oauth_id_token_validation": {
        "title": "OIDC ID Token Signature / Claim Validation Bypass",
        "explanation": "The endpoint accepts tampered or unverified OpenID Connect ID tokens. Attackers can forge user identities, escalate privileges, or impersonate other accounts by altering unverified JWT claims.",
        "recommendation": "Verify ID token cryptographic signatures against the provider's JWKS endpoint, assert standard claims (iss, aud, exp), and reject tokens signed with the 'none' algorithm.",
    },
    "api_key_scope_escalation": {
        "title": "API Key Privilege / Scope Escalation",
        "explanation": "Protected write endpoints accept read-only API keys without enforcing scope boundaries. Attackers with limited read access can execute destructive state-changing operations.",
        "recommendation": "Implement fine-grained scope authorization checks in middleware, verifying that the supplied API key record contains the explicit 'write' scope before routing to mutating handlers.",
    },
    "api_key_entropy_check": {
        "title": "Insufficient API Key Character-Set Entropy",
        "explanation": "Configured API keys exhibit low Shannon entropy or predictable character patterns. Low-entropy keys are susceptible to offline brute-force and dictionary enumeration attacks.",
        "recommendation": "Generate API keys using cryptographically secure pseudorandom number generators (CSPRNG) with at least 80 bits of effective entropy (e.g. 32-character Base64 or Hex strings).",
    },
    "api_key_rate_limiting": {
        "title": "Missing Burst Rate Limiting on API Endpoints",
        "explanation": "The API endpoint does not throttle rapid bursts of unauthenticated or authenticated requests. Attackers can perform high-frequency brute force attacks or cause resource exhaustion.",
        "recommendation": "Deploy token bucket or sliding-window rate limiters at the API gateway layer, returning HTTP 429 Too Many Requests with standard Retry-After headers when thresholds are exceeded.",
    },
    "api_key_error_leakage": {
        "title": "Verbose Error Diagnostics / Internal Stack Trace Leakage",
        "explanation": "Malformed API key requests trigger unhandled server exceptions that leak framework stack traces or raw key bytes in response bodies and headers.",
        "recommendation": "Implement centralized error handling middleware that masks internal exception details, logs diagnostics server-side, and returns generic error JSON objects.",
    },
    "session_fixation": {
        "title": "Session Identifier Fixation Vulnerability",
        "explanation": "The server maintains the pre-authentication session cookie across the user login boundary. An attacker who sets a known cookie in a victim's browser can hijack the session once authenticated.",
        "recommendation": "Regenerate and reissue a new, distinct session identifier upon every successful authentication, destroying the old pre-auth session ID.",
    },
    "session_csrf_missing": {
        "title": "Cross-Site Request Forgery (CSRF) Protection Missing",
        "explanation": "State-changing endpoints relying on cookie authentication do not validate CSRF tokens or enforce SameSite policies. Attackers can forge cross-origin requests on behalf of authenticated users.",
        "recommendation": "Implement anti-CSRF token verification on all mutating HTTP methods (POST, PUT, DELETE) and configure session cookies with 'SameSite=Lax' or 'SameSite=Strict'.",
    },
    "session_token_entropy": {
        "title": "Weak Session Identifier Entropy",
        "explanation": "Session identifiers possess predictable sequences or less than 80 bits of effective entropy, enabling session prediction and hijacking.",
        "recommendation": "Generate session IDs using a CSPRNG with at least 128 bits of entropy (e.g., 16 random bytes formatted in hex or URL-safe base64).",
    },
    "session_logout_invalidation": {
        "title": "Missing Server-Side Session Revocation on Logout",
        "explanation": "The logout endpoint clears client-side cookies without invalidating the active session record in the server session store. Replaying the pre-logout cookie succeeds post-logout.",
        "recommendation": "Invalidate the session ID server-side in the session cache/database immediately upon logout, preventing any subsequent authentication with the retired token.",
    },
}


def build_fallback_finding(probe: Dict[str, Any], snippet_info: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Constructs a deterministic fallback finding if the AI model output fails after retry.

    Guarantees that a FAIL probe is never dropped from the report.
    """
    probe_id = probe.get("id", "unknown_probe")
    domain_info = PROBE_DOMAIN_KNOWLEDGE.get(
        probe_id,
        {
            "title": f"Security Finding: {probe_id}",
            "explanation": f"Automated probe detected a security failure: {probe.get('actual_behavior', 'Endpoint failed validation')}.",
            "recommendation": "Perform manual code and architecture review for this authentication endpoint.",
        },
    )

    finding: Dict[str, Any] = {
        "probe_id": probe_id,
        "severity": probe.get("severity", "HIGH"),
        "title": domain_info["title"],
        "explanation": domain_info["explanation"],
        "recommendation": domain_info["recommendation"],
        "generated_by": "fallback-template",
    }

    if snippet_info is not None:
        finding["affected_code"] = snippet_info

    return finding


def assemble_finding(
    probe: Dict[str, Any],
    model_content: Dict[str, Any],
    snippet_info: Optional[Dict[str, Any]],
    generated_by: str = "qwen2.5-coder-7b-instruct",
) -> Dict[str, Any]:
    """Assembles a Contract 2 finding from probe metadata, model analysis, and optional source snippets."""
    finding: Dict[str, Any] = {
        "probe_id": probe["id"],
        "severity": probe["severity"],  # Copied deterministically from probe
        "title": model_content["title"],
        "explanation": model_content["explanation"],
        "recommendation": model_content["recommendation"],
        "generated_by": generated_by,
    }

    # Only include affected_code if provided in snippet_map — never fabricate
    if snippet_info is not None:
        finding["affected_code"] = {
            "file": snippet_info.get("file", ""),
            "line_range": snippet_info.get("line_range", [1, 1]),
            "snippet": snippet_info.get("snippet", ""),
        }

    return finding
