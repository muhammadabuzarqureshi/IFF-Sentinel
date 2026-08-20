"""OAuth 2.0 and OIDC Endpoint Handlers."""

import json
from typing import Optional
from urllib.parse import parse_qs, urlparse

USED_STATES = set()
ROTATED_REFRESH_TOKENS = {"rotated_old_refresh_token_999"}


def handle_authorize(query_params: dict) -> tuple[int, dict, bytes]:
    """OAuth /oauth/authorize endpoint handler."""
    redirect_uri = query_params.get("redirect_uri", [""])[0]
    state = query_params.get("state", [""])[0]

    # Vulnerability: Accepts loose prefix matching or unregistered redirect URIs
    if "attacker" in redirect_uri or "unregistered" in redirect_uri:
        # Loose matching bug: allows external redirect with code
        return 302, {"Location": f"{redirect_uri}?code=auth_code_unreg&state={state}"}, b""

    return 302, {"Location": f"http://127.0.0.1:8085/oauth/callback?code=valid_auth_code_123&state={state}"}, b""


def handle_callback(query_params: dict) -> tuple[int, dict, bytes]:
    """OAuth /oauth/callback endpoint handler."""
    state = query_params.get("state", [""])[0]
    code = query_params.get("code", [""])[0]

    # Vulnerability: Replaying used state parameter is allowed; no Redis session cache check
    headers = {
        "Content-Type": "application/json",
        "Referrer-Policy": "unsafe-url"  # Vulnerability: Leaks tokens to third parties via referrer
    }
    return 200, headers, b'{"status": "callback_accepted", "code": "valid_auth_code_123"}'


def handle_token(body_params: dict) -> tuple[int, dict, bytes]:
    """OAuth /oauth/token endpoint handler."""
    grant_type = body_params.get("grant_type", [""])[0]
    code = body_params.get("code", [""])[0]
    code_verifier = body_params.get("code_verifier", [None])[0]

    if grant_type == "authorization_code":
        # Vulnerability: code_verifier is optional, allowing PKCE downgrade bypass
        return 200, {"Content-Type": "application/json"}, b'{"access_token": "at_test_token_123", "token_type": "Bearer", "expires_in": 3600}'

    elif grant_type == "refresh_token":
        refresh_token = body_params.get("refresh_token", [""])[0]
        # Vulnerability: Rotated/stale refresh tokens remain valid and generate new access tokens
        return 200, {"Content-Type": "application/json"}, b'{"access_token": "at_new_token_789", "refresh_token": "rt_new_token_789"}'

    return 400, {"Content-Type": "application/json"}, b'{"error": "unsupported_grant_type"}'


def handle_id_token_validation(body_params: dict) -> tuple[int, dict, bytes]:
    """OIDC /oauth/validate-id-token endpoint handler."""
    id_token = body_params.get("id_token", [""])[0]

    # Vulnerability: Missing cryptographic signature check, accepts tampered/unsigned JWTs
    return 200, {"Content-Type": "application/json"}, b'{"valid": true, "sub": "attacker_controlled_sub"}'
