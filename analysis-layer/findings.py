"""What each check means, in words that do not need an AI model."""

# id: (title, why it matters, how to fix it)
KNOWLEDGE = {
    "oauth_state_replay": (
        "A login callback can be used twice",
        "The server accepted the same callback address a second time. Somebody who finds an old callback address, "
        "for example in the browser history or a log, can use it again.",
        "Save each state value on the server with the browser session that asked for it. Delete it as soon as it is used "
        "and refuse any callback whose state is unknown. Authorization codes must also work only once.",
    ),
    "oauth_pkce_stripping": (
        "The PKCE verifier is not checked",
        "The server gave out tokens without the right code_verifier. PKCE exists to protect a stolen authorization code, "
        "and without this check a stolen code is enough to log in.",
        "Save the code_challenge with the authorization code. At the token endpoint, require code_verifier and compare "
        "BASE64URL(SHA256(code_verifier)) with the saved challenge before giving out tokens.",
    ),
    "oauth_redirect_uri_manipulation": (
        "Codes can be sent to an unknown website",
        "The server sent the user, with the authorization code, to an address that is not registered. "
        "An attacker can send a login link that delivers the victim's code to their own website.",
        "Compare redirect_uri with the registered addresses as exact text. Do not allow wildcards or partial matches, "
        "and show an error page instead of redirecting when it does not match.",
    ),
    "oauth_token_leakage_referrer": (
        "The callback address can leak to other websites",
        "The callback page has the authorization code in its address and lets the browser tell other websites that address. "
        "A link, image or script from another site on that page can reveal the code.",
        "Send 'Referrer-Policy: no-referrer' on the callback page, and redirect to a clean address as soon as the code is used.",
    ),
    "oauth_refresh_token_reuse": (
        "An old refresh token still works",
        "The server gave a new refresh token but still accepts the old one. A stolen refresh token stays useful for a long "
        "time and nobody notices.",
        "Make each refresh token work once. If an old one is used again, cancel all tokens that came from the same login.",
    ),
    "oauth_id_token_validation": (
        "Forged ID tokens are accepted",
        "The server accepted an ID token that was changed after it was signed. Anyone can write a token with another "
        "person's user ID and log in as them.",
        "Check the signature with the provider's public keys using a fixed list of allowed algorithms, never 'none'. "
        "Then check iss, aud and exp.",
    ),
    "api_key_scope_escalation": (
        "A read-only key can write",
        "The server accepted a write request with a key that may only read. Anyone who has a read-only key can change data.",
        "Save the allowed actions with each key and check them on the server before every request that changes something.",
    ),
    "api_key_entropy_check": (
        "The API key is easy to guess",
        "The key is short or follows a pattern, so an attacker can find it by trying.",
        "Create keys from at least 16 bytes (128 bits) of a cryptographic random generator, for example "
        "secrets.token_urlsafe(32) in Python.",
    ),
    "api_key_rate_limiting": (
        "There is no limit on requests",
        "The server answered a fast series of requests without slowing it down. An attacker can try many keys or overload the server.",
        "Count requests per key and per address and answer 429 with a Retry-After header when there are too many.",
    ),
    "api_key_error_leakage": (
        "Error messages show internal details",
        "A wrong key made the server show internal details or repeat the key. This helps an attacker understand the server "
        "and can put keys into logs.",
        "Handle errors in one place. Write the details to the server log and send the user only a short general message.",
    ),
    "session_fixation": (
        "The session does not change at login",
        "The session from before the login is logged in afterwards. An attacker can give a victim a session they know, "
        "wait for the login and then use it.",
        "Create a new session ID at every login and delete the old one.",
    ),
    "session_csrf_missing": (
        "Other websites can send requests for the user",
        "The server accepted a change that came from another website. A page the user visits can change their account "
        "without them knowing.",
        "Require a CSRF token, or check the Origin header, on every request that changes something. Also set SameSite=Lax "
        "or Strict on the session cookie.",
    ),
    "session_token_entropy": (
        "Session IDs are easy to guess",
        "The session ID is short or follows a pattern, so an attacker can guess the session of another user.",
        "Create session IDs from at least 16 bytes (128 bits) of a cryptographic random generator.",
    ),
    "session_logout_invalidation": (
        "Logging out does not end the session",
        "The session still worked after logout. A stolen session cookie stays useful even when the user logs out.",
        "Delete the session on the server at logout. Clearing the cookie in the browser is not enough.",
    ),
}

BUILT_IN = "built-in text"


def build_finding(probe, snippet=None, ai=None):
    """One entry for the report. `ai` is (explanation, recommendation, model name) or None."""
    probe_id = probe["id"]
    actual = probe.get("actual_behavior", "")
    title, why, fix = KNOWLEDGE.get(
        probe_id, (f"Check failed: {probe_id}", actual, "Look at the evidence and review this part of the code.")
    )
    author = BUILT_IN
    if probe["result"] == "ERROR":
        # Nothing was proved, so the report must not say that there is a hole.
        title = f"Could not check: {probe_id}"
        why = f"This is not a finding about your code. The check could not finish: {actual}"
        fix = "Check that the server is running and that the target file is right, then run it again."
    elif ai:
        why, fix, author = ai
    finding = {
        "probe_id": probe_id,
        "result": probe["result"],
        "severity": probe["severity"],
        "title": title,
        "explanation": why,
        "recommendation": fix,
        "generated_by": author,
    }
    if snippet:
        finding["affected_code"] = snippet
    return finding
