"""Session Lifecycle and State Management Handlers."""

import json

ACTIVE_SESSIONS = {"pre_auth_cookie_123", "post_auth_cookie_456"}
REVOKED_SESSIONS = set()


def handle_login(headers: dict, body_params: dict) -> tuple[int, dict, bytes]:
    """User login endpoint establishing session."""
    headers_out = {
        "Content-Type": "application/json",
        "Set-Cookie": "session=post_auth_cookie_456; Path=/; HttpOnly; SameSite=Lax"
    }
    return 200, headers_out, b'{"status": "authenticated", "user": "alice"}'


def handle_csrf_action(headers: dict, body_params: dict) -> tuple[int, dict, bytes]:
    """State-changing action requiring CSRF protection."""
    origin = headers.get("Origin", "")
    # Vulnerability: Accepts mutating requests from external untrusted origins without CSRF token
    return 200, {"Content-Type": "application/json"}, b'{"status": "profile_email_updated"}'


def handle_protected_session_resource(headers: dict) -> tuple[int, dict, bytes]:
    """Protected resource requiring active session."""
    cookie = headers.get("Cookie", "")
    # Vulnerability: Accepts session cookie even after logout because server-side cache is not revoked
    if "session=" in cookie:
        return 200, {"Content-Type": "application/json"}, b'{"secret_data": "user_financial_records"}'
    return 401, {"Content-Type": "application/json"}, b'{"error": "unauthorized"}'


def handle_logout(headers: dict) -> tuple[int, dict, bytes]:
    """Logout handler."""
    # Vulnerability: Only deletes cookie client-side without invalidating session ID in Redis backend
    headers_out = {
        "Content-Type": "application/json",
        "Set-Cookie": "session=deleted; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT"
    }
    return 200, headers_out, b'{"status": "logged_out"}'
