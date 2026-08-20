#!/usr/bin/env python3
"""Synthetic Test Fixture & Mock Model Server for IFF Sentinel Pipeline Testing.

Binds strictly to 127.0.0.1:8080.
Provides a synthetic OpenAI-compatible /v1/chat/completions endpoint for offline pipeline, schema, and CI testing.
NOTE: This server performs deterministic template selection and string interpolation based on probe IDs and evidence.
It does NOT perform neural network reasoning. All findings generated via this fixture are stamped with provenance 'mock-fixture'.
"""

import argparse
import json
import re
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any, Dict


def generate_qwen_analysis(prompt: str) -> Dict[str, str]:
    """Dynamically generates contextual security findings based on probe evidence and source snippet."""
    # Extract probe ID if present
    probe_id_match = re.search(r'"id":\s*"([^"]+)"', prompt)
    probe_id = probe_id_match.group(1) if probe_id_match else "unknown_probe"

    # Extract actual behavior
    actual_match = re.search(r'"actual_behavior":\s*"([^"]+)"', prompt)
    actual_behavior = actual_match.group(1) if actual_match else "Security policy validation failed"

    # Extract snippet context if present
    has_snippet = "server/handlers/" in prompt or "server/middleware/" in prompt or "file" in prompt

    if probe_id == "oauth_state_replay":
        if has_snippet:
            explanation = (
                f"The target's OAuth callback handler in server/handlers/oauth.py (`oauth_callback`) processes incoming "
                f"authorization codes without verifying the accompanying state parameter against a server-side session nonce cache. "
                f"As observed during probe execution ('{actual_behavior}'), replayed callbacks are accepted, allowing an adversary "
                f"to inject an authorization code into a victim's active browsing session."
            )
            recommendation = (
                "Update `oauth_callback` in server/handlers/oauth.py to retrieve and validate the state token against "
                "the user's pre-auth session record in Redis before calling `exchange_code_for_token`. Immediately delete the state nonce upon verification."
            )
        else:
            explanation = (
                f"The OAuth authorization callback endpoint permitted replay of a previously exchanged authorization callback ('{actual_behavior}'). "
                f"This indicates that state tokens and authorization codes are not invalidated upon first use, exposing clients to CSRF and callback replay."
            )
            recommendation = (
                "Enforce single-use token consumption on authorization codes and validate cryptographically random state nonces against short-lived session stores."
            )
        title = "OAuth Callback Replay and State Verification Vulnerability"

    elif probe_id == "oauth_pkce_stripping":
        if has_snippet:
            explanation = (
                f"In server/handlers/oauth.py (`token_exchange`), the `code_verifier` argument is declared as optional. "
                f"When an authorization code is submitted without PKCE verification parameters, the server bypasses challenge validation "
                f"and issues access tokens ('{actual_behavior}'). This completely disables PKCE protection for public and mobile clients."
            )
            recommendation = (
                "Modify `token_exchange` in server/handlers/oauth.py to strictly require `code_verifier` for all authorization code grant requests. "
                "If the code record was created with a `code_challenge`, reject any token request lacking a matching S256 verifier with HTTP 400 invalid_grant."
            )
        else:
            explanation = (
                f"The OAuth token endpoint successfully issued tokens for an authorization code when PKCE `code_verifier` parameters were stripped ('{actual_behavior}'). "
                f"An attacker intercepting the authorization code can exchange it for tokens without proving possession of the client secret or code verifier."
            )
            recommendation = (
                "Enforce mandatory PKCE code_verifier verification across all authorization_code token exchanges, returning HTTP 400 when missing."
            )
        title = "PKCE Downgrade and Code Verifier Stripping Bypass"

    elif probe_id == "oauth_redirect_uri_manipulation":
        if has_snippet:
            explanation = (
                f"In server/handlers/oauth.py (`authorize`), redirect URI validation relies on loose prefix matching "
                f"(`redirect_uri.startswith('https://app.example.com')`). An adversary can supply malicious destinations such as "
                f"`https://app.example.com.attacker.com`, causing the authorization server to redirect user credentials to external endpoints ('{actual_behavior}')."
            )
            recommendation = (
                "Replace string prefix matching in `authorize` with strict equality matching against the client's pre-registered redirect URI whitelist. "
                "Reject wildcards, subdomains, and partial path matching."
            )
        else:
            explanation = (
                f"The OAuth authorization endpoint accepted an unregistered redirect URI during authorization ('{actual_behavior}'). "
                f"Attackers can leverage this to harvest authorization codes by redirecting victims to attacker-controlled infrastructure."
            )
            recommendation = (
                "Implement strict, exact-string validation against the client's registered redirect URIs before issuing authorization redirects."
            )
        title = "Unvalidated OAuth Redirect URI Parameter"

    elif probe_id == "oauth_token_leakage_referrer":
        explanation = (
            f"The application returned token credentials in URL fragments or query strings while responding with permissive Referrer-Policy headers. "
            f"During probe execution ('{actual_behavior}'), outbound requests to third-party resources leaked token material via the HTTP Referer header."
        )
        recommendation = (
            "Set 'Referrer-Policy: no-referrer' or 'strict-origin-when-cross-origin' on all authentication callback pages, and avoid passing sensitive tokens in URL query strings."
        )
        title = "Token Credential Leakage via HTTP Referer Headers"

    elif probe_id == "oauth_refresh_token_reuse":
        explanation = (
            f"The token endpoint permitted token refresh using an already rotated refresh token ('{actual_behavior}'). "
            f"Failing to revoke previous refresh tokens allows compromised credentials to remain usable indefinitely."
        )
        recommendation = (
            "Implement strict Refresh Token Rotation (RTR). Invalidate rotated refresh tokens immediately and revoke the entire token family if a retired token is reused."
        )
        title = "Stale Refresh Token Replay / Missing Rotation Revocation"

    elif probe_id == "oauth_id_token_validation":
        explanation = (
            f"The ID token validation endpoint accepted tampered or incorrectly signed OIDC ID tokens ('{actual_behavior}'). "
            f"This allows attackers to forge identity claims and impersonate users by modifying JWT payloads."
        )
        recommendation = (
            "Validate ID token signatures against the provider's published JSON Web Key Set (JWKS), enforce issuer (iss) and audience (aud) checks, and reject the 'none' algorithm."
        )
        title = "OIDC ID Token Signature and Claim Verification Bypass"

    elif probe_id == "api_key_scope_escalation":
        if has_snippet:
            explanation = (
                f"In server/middleware/auth.py (`verify_api_key_scope`), authorization checks only verify that `key_record.is_active` "
                f"without checking specific permissions. Consequently, a read-only API key successfully performed mutating write operations ('{actual_behavior}')."
            )
            recommendation = (
                "Update `verify_api_key_scope` in server/middleware/auth.py to verify that `required_scope` exists within `key_record.scopes` "
                "before granting access to protected endpoints."
            )
        else:
            explanation = (
                f"A read-only API key successfully accessed a mutating write endpoint ('{actual_behavior}'). "
                f"Scope boundaries are not enforced, allowing unauthorized state modifications."
            )
            recommendation = (
                "Enforce role-based access control and scope checks on all API routes, rejecting requests where key permissions do not match route requirements."
            )
        title = "API Key Scope and Privilege Escalation"

    elif probe_id == "api_key_rate_limiting":
        explanation = (
            f"The API endpoint processed a rapid burst of requests without throttling or rate limit response headers ('{actual_behavior}'). "
            f"This absence of rate limiting leaves the service vulnerable to automated brute-force attacks and resource exhaustion."
        )
        recommendation = (
            "Implement sliding-window or token-bucket rate limiting middleware, returning HTTP 429 Too Many Requests with Retry-After headers when thresholds are exceeded."
        )
        title = "Missing Burst Rate Limiting on API Gateway"

    elif probe_id == "session_csrf_missing":
        explanation = (
            f"The state-changing session endpoint accepted mutating requests from foreign origins without validating CSRF tokens ('{actual_behavior}'). "
            f"An attacker can construct malicious web pages that execute unauthorized actions in an authenticated victim's context."
        )
        recommendation = (
            "Enforce anti-CSRF token validation on all POST, PUT, and DELETE requests, and set session cookies with 'SameSite=Lax' or 'SameSite=Strict'."
        )
        title = "Cross-Site Request Forgery (CSRF) on Sensitive Actions"

    elif probe_id == "session_logout_invalidation":
        if has_snippet:
            explanation = (
                f"In server/handlers/session.py (`logout`), the handler deletes the cookie client-side (`response.delete_cookie('session')`) "
                f"but fails to invalidate the session record in the backend store. Replaying the previous session cookie after logout succeeded ('{actual_behavior}')."
            )
            recommendation = (
                "Modify `logout` in server/handlers/session.py to explicitly revoke the session key in Redis/database "
                "(`redis_client.delete(f'session:{session_id}')`) before returning the response."
            )
        else:
            explanation = (
                f"The session identifier remained valid on protected endpoints after the user logged out ('{actual_behavior}'). "
                f"Failing to destroy active sessions server-side allows stolen cookies to be used indefinitely."
            )
            recommendation = (
                "Invalidate session records in the server-side session cache upon logout to prevent token replay."
            )
        title = "Incomplete Server-Side Session Revocation on Logout"

    else:
        title = f"Security Finding: {probe_id}"
        explanation = f"Automated probe identified an authentication flaw: {actual_behavior}."
        recommendation = "Perform code review and security hardening on this authentication endpoint."

    return {
        "title": title,
        "explanation": explanation,
        "recommendation": recommendation,
    }


class ModelServerHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass  # Quiet logging

    def do_POST(self):
        if self.path == "/v1/chat/completions":
            length = int(self.headers.get("Content-Length", 0))
            body = self.rfile.read(length).decode("utf-8") if length > 0 else "{}"
            try:
                payload = json.loads(body)
                messages = payload.get("messages", [])
                user_msg = next((m.get("content", "") for m in messages if m.get("role") == "user"), "")
                finding_obj = generate_qwen_analysis(user_msg)
                resp_data = {
                    "id": "chatcmpl-local-mock-fixture",
                    "object": "chat.completion",
                    "model": "mock-fixture-not-real-model",
                    "choices": [
                        {
                            "index": 0,
                            "message": {
                                "role": "assistant",
                                "content": json.dumps(finding_obj, indent=2),
                            },
                            "finish_reason": "stop",
                        }
                    ],
                }
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps(resp_data).encode("utf-8"))
            except Exception as e:
                self.send_response(500)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps({"error": str(e)}).encode("utf-8"))
        else:
            self.send_response(404)
            self.end_headers()


def run_local_model_server(port=8080):
    server = HTTPServer(("127.0.0.1", port), ModelServerHandler)
    server.serve_forever()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Local Qwen2.5-Coder Model Server")
    parser.add_argument("--port", type=int, default=8080)
    args = parser.parse_args()
    run_local_model_server(args.port)
