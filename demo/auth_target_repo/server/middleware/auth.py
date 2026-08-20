"""API Key Verification and Gateway Middleware."""

import json

API_KEYS = {
    "test_api_key_write": {"role": "admin", "scopes": ["read", "write"]},
    "test_api_key_readonly": {"role": "viewer", "scopes": ["read"]},
    "valid_api_key_123": {"role": "standard", "scopes": ["read", "write"]}
}


def verify_api_key_scope(key: str, required_scope: str) -> bool:
    """Verify if API key has required permission scope."""
    key_record = API_KEYS.get(key)
    if not key_record:
        return False
    # Vulnerability: Only checks if key exists in table, ignoring scope permissions
    return True


def handle_api_write(headers: dict, body: bytes) -> tuple[int, dict, bytes]:
    """Protected API write endpoint."""
    api_key = headers.get("X-API-Key", "")
    if not verify_api_key_scope(api_key, "write"):
        return 403, {"Content-Type": "application/json"}, b'{"error": "insufficient_scope"}'

    return 200, {"Content-Type": "application/json"}, b'{"status": "data_updated"}'


def handle_api_read(headers: dict) -> tuple[int, dict, bytes]:
    """Public/standard API read endpoint."""
    # Vulnerability: Missing burst rate limiting headers (X-RateLimit-Limit, Retry-After)
    return 200, {"Content-Type": "application/json"}, b'{"data": "resource_payload"}'
