# The 14 checks

Every check first sends a normal request. If that does not work, the result is ERROR, because a server that refuses everything proves nothing.

"Refused" means HTTP 400, 401, 403, 409, 410, 419 or 422. "Accepted" means HTTP 200 to 299. Other answers, such as 404 or 500, are unclear and give ERROR unless the text below says something else.

## OAuth

Most of these checks log in through your authorize address. It must send back a code without showing a login page, so use a test server that does that for the test client.

### oauth_state_replay (high)

Opens the same callback address, with the same `code` and `state`, twice.

- PASS: the first works and the second is refused, or is sent to an error or login page.
- FAIL: both work the same way.
- Good to know: from outside, Sentinel cannot see whether the server refused the state or the code. Both stop this attack. It does not test whether the state belongs to the right browser.

### oauth_pkce_stripping (high)

Gets codes with a PKCE challenge and exchanges one with the right verifier, one with none and one with a wrong one.

- PASS: only the right verifier works.
- FAIL: the exchange works without it or with a wrong one.

### oauth_redirect_uri_manipulation (high)

Asks for a login with `unregistered_redirect_uri`.

- PASS: the server refuses, or redirects somewhere else.
- FAIL: the server redirects to the unknown address, or puts it in a page.
- ERROR: for example a normal page with HTTP 200 that does not mention the address. Open it yourself and look.

### oauth_token_leakage_referrer (medium)

Opens the callback and looks at its `Referrer-Policy`.

- PASS: the policy keeps the address from other sites, or the callback moves on to an address without the code.
- FAIL: the policy is missing or too open. Current browsers protect you when it is missing, but older ones do not.

### oauth_refresh_token_reuse (high)

Uses a refresh token twice. PASS if the second time is refused, FAIL if it works.

### oauth_id_token_validation (high)

Sends a real ID token, then three forged ones: another user with the old signature, a broken signature, and `alg: none`.

- PASS: the real one works and all forged ones are refused.
- FAIL: any forged one works.
- Good to know: it does not test expired tokens or tokens for another app.

## API keys

### api_key_scope_escalation (high)

Reads and then writes with a read-only key. PASS if reading works and writing is refused, FAIL if writing works. If writing works, your test server really gets the write.

### api_key_entropy_check (medium)

Estimates how random the key is from its length and characters, and looks for simple patterns. This check does not contact the server, and it is only an estimate: a key can look random and still come from a weak generator. PASS from 80 bits.

### api_key_error_leakage (low)

Sends a wrong key and looks for stack traces, debug headers and the key itself in the answer. PASS if the key is refused without any of these, FAIL if one is found, also when the answer is a 500 error.

### api_key_rate_limiting (medium)

Sends `rate_limit_request_count` requests at once.

- PASS: at least one answer is HTTP 429.
- FAIL: all are accepted.
- Good to know: a limit that is higher than your burst shows up as FAIL. Raise the number if your limit is high on purpose.

## Sessions

### session_fixation (high)

Logs in with a session ID that was there before the login, then opens the protected page with the old ID. PASS if it is refused, FAIL if it is logged in.

### session_csrf_missing (high)

Sends a change as if it came from a form on another website (another `Origin`), then the same change from your own site.

- PASS: only the one from your own site works, or both are refused with a message about CSRF.
- FAIL: the one from the other website works.
- Good to know: a `SameSite=Lax` or `Strict` cookie stops this attack in current browsers. The check still says FAIL if the server itself does not check, and the report mentions the cookie.

### session_token_entropy (medium)

Logs in twice and estimates how random the session IDs are. PASS if they are different and have at least 80 bits each.

### session_logout_invalidation (high)

Logs in, logs out and opens the protected page with the old session. PASS if it is refused, FAIL if it still works.
