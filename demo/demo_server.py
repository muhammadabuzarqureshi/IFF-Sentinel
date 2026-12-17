#!/usr/bin/env python3
"""A small login server to try IFF Sentinel on. Never use this code in a real product.

    python demo/demo_server.py                  # 10 security holes, each marked HOLE below
    python demo/demo_server.py --mode after     # the same server with the holes closed

Everything is kept in memory and it only listens on this computer.
"""

import argparse
import base64
import hashlib
import hmac
import json
import secrets
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from socketserver import TCPServer
from urllib.parse import parse_qs, urlencode, urlparse

CLIENT_ID = "demo_client_id"
CLIENT_SECRET = "demo_client_secret"
USER = ("demouser", "password123")
READ_KEY = "demo_ro_7Xk2mQ9vLp4Rz8Tn3Wc6Yb1Hd5Gf0Js"
RATE_LIMIT = 8  # requests in 2 seconds


class Server(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, port, fixed):
        super().__init__(("127.0.0.1", port), Handler)
        self.fixed = fixed
        self.site = f"http://127.0.0.1:{self.server_address[1]}"
        self.lock = threading.Lock()
        self.signing_key = secrets.token_bytes(32)
        self.codes = {}  # code -> PKCE challenge
        self.used_states = set()
        self.refresh_tokens = set()
        self.sessions = set()
        self.reads = []

    def server_bind(self):
        # The normal version looks up the computer's name, which can take half a minute on a Mac.
        TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address[:2]

    def handle_error(self, request, client_address):
        if not isinstance(sys.exception(), ConnectionError):  # the client just closed the connection
            super().handle_error(request, client_address)


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    # --- OAuth ---

    def authorize(self, query):
        target = query.get("redirect_uri", "")
        if self.server.fixed and target != f"{self.server.site}/oauth/callback":
            return self.reply(400, {"error": "invalid_redirect_uri"})
        # HOLE oauth_redirect_uri_manipulation: any address is accepted.
        code = secrets.token_urlsafe(24)
        self.server.codes[code] = query.get("code_challenge", "")
        self.reply(302, headers={"Location": f"{target}?{urlencode({'code': code, 'state': query.get('state', '')})}"})

    def callback(self, query):
        state = query.get("state", "")
        if self.server.fixed:
            with self.server.lock:
                used = state in self.server.used_states
                self.server.used_states.add(state)
            if used:
                return self.reply(400, {"error": "state_already_used"})
            return self.reply(200, {"status": "ok"}, {"Referrer-Policy": "no-referrer"})
        # HOLE oauth_state_replay: the state is not remembered, so a callback works again and again.
        # HOLE oauth_token_leakage_referrer: links on this page tell other sites the full address.
        self.reply(200, {"status": "ok"}, {"Referrer-Policy": "unsafe-url"})

    def token(self, form):
        if form.get("grant_type") == "authorization_code":
            challenge = self.server.codes.pop(form.get("code"), None)
            if challenge is None:
                return self.reply(400, {"error": "invalid_grant"})
            if self.server.fixed:
                verifier = form.get("code_verifier", "")
                if b64(hashlib.sha256(verifier.encode()).digest()) != challenge:
                    return self.reply(400, {"error": "invalid_grant"})
            # HOLE oauth_pkce_stripping: the code_verifier is not checked.
            return self.give_tokens()
        if form.get("grant_type") == "refresh_token":
            token = form.get("refresh_token")
            if token not in self.server.refresh_tokens:
                return self.reply(400, {"error": "invalid_grant"})
            if self.server.fixed:
                self.server.refresh_tokens.discard(token)
            # HOLE oauth_refresh_token_reuse: the old refresh token stays valid.
            return self.give_tokens()
        self.reply(400, {"error": "unsupported_grant_type"})

    def give_tokens(self):
        refresh = secrets.token_urlsafe(24)
        self.server.refresh_tokens.add(refresh)
        head = b64(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
        body = b64(json.dumps({"sub": "demouser", "aud": CLIENT_ID, "iss": self.server.site}).encode())
        id_token = f"{head}.{body}.{self.sign(f'{head}.{body}')}"
        self.reply(200, {"access_token": secrets.token_urlsafe(24), "refresh_token": refresh, "id_token": id_token})

    def sign(self, text):
        return b64(hmac.new(self.server.signing_key, text.encode(), hashlib.sha256).digest())

    def validate_id_token(self):
        token = self.headers.get("Authorization", "").removeprefix("Bearer ")
        if token.count(".") != 2:
            return self.reply(401, {"error": "invalid_token"})
        signed, _, signature = token.rpartition(".")
        if self.server.fixed and not hmac.compare_digest(signature, self.sign(signed)):
            return self.reply(401, {"error": "invalid_token"})
        # HOLE oauth_id_token_validation: the signature is not checked, so anyone can write a token.
        claims = signed.split(".")[1]
        self.reply(200, json.loads(base64.urlsafe_b64decode(claims + "==")))

    # --- API key ---

    def has_key(self):
        return self.headers.get("Authorization") == f"Bearer {READ_KEY}"

    def read_data(self):
        if not self.has_key():
            return self.reply(401, {"error": "invalid_api_key"})
        if self.server.fixed:
            with self.server.lock:
                now = time.monotonic()
                self.server.reads = [t for t in self.server.reads if now - t < 2]
                self.server.reads.append(now)
                too_many = len(self.server.reads) > RATE_LIMIT
            if too_many:
                return self.reply(429, {"error": "rate_limit_exceeded"}, {"Retry-After": "2"})
        # HOLE api_key_rate_limiting: there is no limit.
        self.reply(200, {"data": "read_ok"})

    def write_data(self):
        if not self.has_key():
            return self.reply(401, {"error": "invalid_api_key"})
        if self.server.fixed:
            return self.reply(403, {"error": "insufficient_scope"})
        # HOLE api_key_scope_escalation: the key is known, but nobody checks that it may only read.
        self.reply(200, {"status": "written"})

    # --- Sessions ---

    def session(self):
        for part in self.headers.get("Cookie", "").split(";"):
            name, _, value = part.strip().partition("=")
            if name == "session":
                return value
        return None

    def login(self, body):
        try:
            data = json.loads(body)
        except ValueError:
            data = {}
        if (data.get("username"), data.get("password")) != USER:
            return self.reply(401, {"error": "wrong_login"})
        session = secrets.token_urlsafe(32)
        self.server.sessions.add(session)
        self.reply(200, {"status": "ok"}, {"Set-Cookie": f"session={session}; Path=/; HttpOnly"})

    def protected(self):
        if self.session() not in self.server.sessions:
            return self.reply(401, {"error": "not_logged_in"})
        self.reply(200, {"user": USER[0]})

    def change_email(self):
        if self.session() not in self.server.sessions:
            return self.reply(401, {"error": "not_logged_in"})
        if self.server.fixed and self.headers.get("Origin") != self.server.site:
            return self.reply(403, {"error": "csrf_check_failed"})
        # HOLE session_csrf_missing: a form on any other website can send this for the user.
        self.reply(200, {"status": "email_changed"})

    def logout(self):
        if self.server.fixed:
            self.server.sessions.discard(self.session())
        # HOLE session_logout_invalidation: only the browser forgets the session, the server does not.
        self.reply(200, {"status": "logged_out"}, {"Set-Cookie": "session=; Max-Age=0; Path=/"})

    # --- Plumbing ---

    def reply(self, status, body=None, headers=None):
        data = json.dumps(body or {}).encode()
        self.send_response(status)
        for name, value in {"Content-Type": "application/json", "Content-Length": str(len(data)), **(headers or {})}.items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlparse(self.path)
        query = {k: v[0] for k, v in parse_qs(url.query).items()}
        routes = {
            "/health": lambda: self.reply(200, {"status": "ok"}),
            "/login": lambda: self.reply(200, {"page": "login"}),
            "/oauth/authorize": lambda: self.authorize(query),
            "/oauth/callback": lambda: self.callback(query),
            "/oauth/validate-id-token": self.validate_id_token,
            "/api/read": self.read_data,
            "/api/protected": self.protected,
        }
        routes.get(url.path, lambda: self.reply(404, {"error": "not_found"}))()

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("utf-8", "replace")
        routes = {
            "/oauth/token": lambda: self.token({k: v[0] for k, v in parse_qs(body).items()}),
            "/api/write": self.write_data,
            "/login": lambda: self.login(body),
            "/logout": self.logout,
            "/api/change-email": self.change_email,
        }
        routes.get(urlparse(self.path).path, lambda: self.reply(404, {"error": "not_found"}))()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--mode", default="before", choices=["before", "after"])
    parser.add_argument("--port", type=int, default=8085)
    args = parser.parse_args()
    server = Server(args.port, fixed=args.mode == "after")
    print(f"Demo login server ({args.mode}) on {server.site}. Stop it with Ctrl+C.", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
