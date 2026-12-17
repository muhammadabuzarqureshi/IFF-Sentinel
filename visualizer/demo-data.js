// Made by: python cli/sentinel.py demo --save
window.DEMO_REPORTS = {
 "before": {
  "run_id": "94a6ca62-c330-4a9a-ba36-9021561d9d30",
  "target": "http://127.0.0.1:8085",
  "git_ref": "demo-before",
  "timestamp": "2026-12-17T07:02:05Z",
  "summary": {
   "total_probes": 14,
   "passed": 4,
   "failed": 10,
   "errors": 0
  },
  "probes": [
   {
    "id": "oauth_state_replay",
    "result": "FAIL"
   },
   {
    "id": "oauth_pkce_stripping",
    "result": "FAIL"
   },
   {
    "id": "oauth_redirect_uri_manipulation",
    "result": "FAIL"
   },
   {
    "id": "oauth_token_leakage_referrer",
    "result": "FAIL"
   },
   {
    "id": "oauth_refresh_token_reuse",
    "result": "FAIL"
   },
   {
    "id": "oauth_id_token_validation",
    "result": "FAIL"
   },
   {
    "id": "api_key_scope_escalation",
    "result": "FAIL"
   },
   {
    "id": "api_key_entropy_check",
    "result": "PASS"
   },
   {
    "id": "api_key_error_leakage",
    "result": "PASS"
   },
   {
    "id": "api_key_rate_limiting",
    "result": "FAIL"
   },
   {
    "id": "session_fixation",
    "result": "PASS"
   },
   {
    "id": "session_csrf_missing",
    "result": "FAIL"
   },
   {
    "id": "session_token_entropy",
    "result": "PASS"
   },
   {
    "id": "session_logout_invalidation",
    "result": "FAIL"
   }
  ],
  "findings": [
   {
    "probe_id": "oauth_state_replay",
    "result": "FAIL",
    "severity": "HIGH",
    "title": "A login callback can be used twice",
    "explanation": "The server accepted the same callback address a second time. Somebody who finds an old callback address, for example in the browser history or a log, can use it again.",
    "recommendation": "Save each state value on the server with the browser session that asked for it. Delete it as soon as it is used and refuse any callback whose state is unknown. Authorization codes must also work only once.",
    "generated_by": "built-in text",
    "affected_code": {
     "file": "demo/demo_server.py",
     "line_range": [
      70,
      83
     ],
     "snippet": "def callback(self, query):\n    state = query.get(\"state\", \"\")\n    if self.server.fixed:\n        with self.server.lock:\n            used = state in self.server.used_states\n            self.server.used_states.add(state)\n        if used:\n            return self.reply(400, {\"error\": \"state_already_used\"})\n        return self.reply(200, {\"status\": \"ok\"}, {\"Referrer-Policy\": \"no-referrer\"})\n    # HOLE oauth_state_replay: the state is not remembered, so a callback works again and again.\n    # HOLE oauth_token_leakage_referrer: links on this page tell other sites the full address.\n    self.reply(200, {\"status\": \"ok\"}, {\"Referrer-Policy\": \"unsafe-url\"})\n\ndef token(self, form):"
    }
   },
   {
    "probe_id": "oauth_pkce_stripping",
    "result": "FAIL",
    "severity": "HIGH",
    "title": "The PKCE verifier is not checked",
    "explanation": "The server gave out tokens without the right code_verifier. PKCE exists to protect a stolen authorization code, and without this check a stolen code is enough to log in.",
    "recommendation": "Save the code_challenge with the authorization code. At the token endpoint, require code_verifier and compare BASE64URL(SHA256(code_verifier)) with the saved challenge before giving out tokens.",
    "generated_by": "built-in text",
    "affected_code": {
     "file": "demo/demo_server.py",
     "line_range": [
      83,
      94
     ],
     "snippet": "def token(self, form):\n    if form.get(\"grant_type\") == \"authorization_code\":\n        challenge = self.server.codes.pop(form.get(\"code\"), None)\n        if challenge is None:\n            return self.reply(400, {\"error\": \"invalid_grant\"})\n        if self.server.fixed:\n            verifier = form.get(\"code_verifier\", \"\")\n            if b64(hashlib.sha256(verifier.encode()).digest()) != challenge:\n                return self.reply(400, {\"error\": \"invalid_grant\"})\n        # HOLE oauth_pkce_stripping: the code_verifier is not checked.\n        return self.give_tokens()\n    if form.get(\"grant_type\") == \"refresh_token\":"
    }
   },
   {
    "probe_id": "oauth_redirect_uri_manipulation",
    "result": "FAIL",
    "severity": "HIGH",
    "title": "Codes can be sent to an unknown website",
    "explanation": "The server sent the user, with the authorization code, to an address that is not registered. An attacker can send a login link that delivers the victim's code to their own website.",
    "recommendation": "Compare redirect_uri with the registered addresses as exact text. Do not allow wildcards or partial matches, and show an error page instead of redirecting when it does not match.",
    "generated_by": "built-in text",
    "affected_code": {
     "file": "demo/demo_server.py",
     "line_range": [
      61,
      68
     ],
     "snippet": "def authorize(self, query):\n    target = query.get(\"redirect_uri\", \"\")\n    if self.server.fixed and target != f\"{self.server.site}/oauth/callback\":\n        return self.reply(400, {\"error\": \"invalid_redirect_uri\"})\n    # HOLE oauth_redirect_uri_manipulation: any address is accepted.\n    code = secrets.token_urlsafe(24)\n    self.server.codes[code] = query.get(\"code_challenge\", \"\")\n    self.reply(302, headers={\"Location\": f\"{target}?{urlencode({'code': code, 'state': query.get('state', '')})}\"})"
    }
   },
   {
    "probe_id": "oauth_token_leakage_referrer",
    "result": "FAIL",
    "severity": "MEDIUM",
    "title": "The callback address can leak to other websites",
    "explanation": "The callback page has the authorization code in its address and lets the browser tell other websites that address. A link, image or script from another site on that page can reveal the code.",
    "recommendation": "Send 'Referrer-Policy: no-referrer' on the callback page, and redirect to a clean address as soon as the code is used.",
    "generated_by": "built-in text",
    "affected_code": {
     "file": "demo/demo_server.py",
     "line_range": [
      70,
      83
     ],
     "snippet": "def callback(self, query):\n    state = query.get(\"state\", \"\")\n    if self.server.fixed:\n        with self.server.lock:\n            used = state in self.server.used_states\n            self.server.used_states.add(state)\n        if used:\n            return self.reply(400, {\"error\": \"state_already_used\"})\n        return self.reply(200, {\"status\": \"ok\"}, {\"Referrer-Policy\": \"no-referrer\"})\n    # HOLE oauth_state_replay: the state is not remembered, so a callback works again and again.\n    # HOLE oauth_token_leakage_referrer: links on this page tell other sites the full address.\n    self.reply(200, {\"status\": \"ok\"}, {\"Referrer-Policy\": \"unsafe-url\"})\n\ndef token(self, form):"
    }
   },
   {
    "probe_id": "oauth_refresh_token_reuse",
    "result": "FAIL",
    "severity": "HIGH",
    "title": "An old refresh token still works",
    "explanation": "The server gave a new refresh token but still accepts the old one. A stolen refresh token stays useful for a long time and nobody notices.",
    "recommendation": "Make each refresh token work once. If an old one is used again, cancel all tokens that came from the same login.",
    "generated_by": "built-in text",
    "affected_code": {
     "file": "demo/demo_server.py",
     "line_range": [
      94,
      101
     ],
     "snippet": "if form.get(\"grant_type\") == \"refresh_token\":\n    token = form.get(\"refresh_token\")\n    if token not in self.server.refresh_tokens:\n        return self.reply(400, {\"error\": \"invalid_grant\"})\n    if self.server.fixed:\n        self.server.refresh_tokens.discard(token)\n    # HOLE oauth_refresh_token_reuse: the old refresh token stays valid.\n    return self.give_tokens()"
    }
   },
   {
    "probe_id": "oauth_id_token_validation",
    "result": "FAIL",
    "severity": "HIGH",
    "title": "Forged ID tokens are accepted",
    "explanation": "The server accepted an ID token that was changed after it was signed. Anyone can write a token with another person's user ID and log in as them.",
    "recommendation": "Check the signature with the provider's public keys using a fixed list of allowed algorithms, never 'none'. Then check iss, aud and exp.",
    "generated_by": "built-in text",
    "affected_code": {
     "file": "demo/demo_server.py",
     "line_range": [
      115,
      124
     ],
     "snippet": "def validate_id_token(self):\n    token = self.headers.get(\"Authorization\", \"\").removeprefix(\"Bearer \")\n    if token.count(\".\") != 2:\n        return self.reply(401, {\"error\": \"invalid_token\"})\n    signed, _, signature = token.rpartition(\".\")\n    if self.server.fixed and not hmac.compare_digest(signature, self.sign(signed)):\n        return self.reply(401, {\"error\": \"invalid_token\"})\n    # HOLE oauth_id_token_validation: the signature is not checked, so anyone can write a token.\n    claims = signed.split(\".\")[1]\n    self.reply(200, json.loads(base64.urlsafe_b64decode(claims + \"==\")))"
    }
   },
   {
    "probe_id": "api_key_scope_escalation",
    "result": "FAIL",
    "severity": "HIGH",
    "title": "A read-only key can write",
    "explanation": "The server accepted a write request with a key that may only read. Anyone who has a read-only key can change data.",
    "recommendation": "Save the allowed actions with each key and check them on the server before every request that changes something.",
    "generated_by": "built-in text",
    "affected_code": {
     "file": "demo/demo_server.py",
     "line_range": [
      145,
      151
     ],
     "snippet": "def write_data(self):\n    if not self.has_key():\n        return self.reply(401, {\"error\": \"invalid_api_key\"})\n    if self.server.fixed:\n        return self.reply(403, {\"error\": \"insufficient_scope\"})\n    # HOLE api_key_scope_escalation: the key is known, but nobody checks that it may only read.\n    self.reply(200, {\"status\": \"written\"})"
    }
   },
   {
    "probe_id": "api_key_rate_limiting",
    "result": "FAIL",
    "severity": "MEDIUM",
    "title": "There is no limit on requests",
    "explanation": "The server answered a fast series of requests without slowing it down. An attacker can try many keys or overload the server.",
    "recommendation": "Count requests per key and per address and answer 429 with a Retry-After header when there are too many.",
    "generated_by": "built-in text",
    "affected_code": {
     "file": "demo/demo_server.py",
     "line_range": [
      131,
      143
     ],
     "snippet": "def read_data(self):\n    if not self.has_key():\n        return self.reply(401, {\"error\": \"invalid_api_key\"})\n    if self.server.fixed:\n        with self.server.lock:\n            now = time.monotonic()\n            self.server.reads = [t for t in self.server.reads if now - t \u003c 2]\n            self.server.reads.append(now)\n            too_many = len(self.server.reads) > RATE_LIMIT\n        if too_many:\n            return self.reply(429, {\"error\": \"rate_limit_exceeded\"}, {\"Retry-After\": \"2\"})\n    # HOLE api_key_rate_limiting: there is no limit.\n    self.reply(200, {\"data\": \"read_ok\"})"
    }
   },
   {
    "probe_id": "session_csrf_missing",
    "result": "FAIL",
    "severity": "HIGH",
    "title": "Other websites can send requests for the user",
    "explanation": "The server accepted a change that came from another website. A page the user visits can change their account without them knowing.",
    "recommendation": "Require a CSRF token, or check the Origin header, on every request that changes something. Also set SameSite=Lax or Strict on the session cookie.",
    "generated_by": "built-in text",
    "affected_code": {
     "file": "demo/demo_server.py",
     "line_range": [
      178,
      184
     ],
     "snippet": "def change_email(self):\n    if self.session() not in self.server.sessions:\n        return self.reply(401, {\"error\": \"not_logged_in\"})\n    if self.server.fixed and self.headers.get(\"Origin\") != self.server.site:\n        return self.reply(403, {\"error\": \"csrf_check_failed\"})\n    # HOLE session_csrf_missing: a form on any other website can send this for the user.\n    self.reply(200, {\"status\": \"email_changed\"})"
    }
   },
   {
    "probe_id": "session_logout_invalidation",
    "result": "FAIL",
    "severity": "HIGH",
    "title": "Logging out does not end the session",
    "explanation": "The session still worked after logout. A stolen session cookie stays useful even when the user logs out.",
    "recommendation": "Delete the session on the server at logout. Clearing the cookie in the browser is not enough.",
    "generated_by": "built-in text",
    "affected_code": {
     "file": "demo/demo_server.py",
     "line_range": [
      186,
      190
     ],
     "snippet": "def logout(self):\n    if self.server.fixed:\n        self.server.sessions.discard(self.session())\n    # HOLE session_logout_invalidation: only the browser forgets the session, the server does not.\n    self.reply(200, {\"status\": \"logged_out\"}, {\"Set-Cookie\": \"session=; Max-Age=0; Path=/\"})"
    }
   }
  ]
 },
 "after": {
  "run_id": "f920a22f-de1f-4684-97b5-504dd03957c8",
  "target": "http://127.0.0.1:8085",
  "git_ref": "demo-after",
  "timestamp": "2026-12-17T07:02:07Z",
  "summary": {
   "total_probes": 14,
   "passed": 14,
   "failed": 0,
   "errors": 0
  },
  "probes": [
   {
    "id": "oauth_state_replay",
    "result": "PASS"
   },
   {
    "id": "oauth_pkce_stripping",
    "result": "PASS"
   },
   {
    "id": "oauth_redirect_uri_manipulation",
    "result": "PASS"
   },
   {
    "id": "oauth_token_leakage_referrer",
    "result": "PASS"
   },
   {
    "id": "oauth_refresh_token_reuse",
    "result": "PASS"
   },
   {
    "id": "oauth_id_token_validation",
    "result": "PASS"
   },
   {
    "id": "api_key_scope_escalation",
    "result": "PASS"
   },
   {
    "id": "api_key_entropy_check",
    "result": "PASS"
   },
   {
    "id": "api_key_error_leakage",
    "result": "PASS"
   },
   {
    "id": "api_key_rate_limiting",
    "result": "PASS"
   },
   {
    "id": "session_fixation",
    "result": "PASS"
   },
   {
    "id": "session_csrf_missing",
    "result": "PASS"
   },
   {
    "id": "session_token_entropy",
    "result": "PASS"
   },
   {
    "id": "session_logout_invalidation",
    "result": "PASS"
   }
  ],
  "findings": []
 }
};
