#!/usr/bin/env python3
"""Deterministic Test Authentication Server for Demo Before/After Runs.

Modes:
- "before" (mode=before): Contains vulnerabilities (PKCE stripping, state replay, scope escalation, logout invalidation).
- "after" (mode=after): All 14 authentication vectors patched and secure.
"""

import argparse
import json
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

MODE = "before"
USED_STATES = set()
VALID_SESSIONS = {"pre_auth_cookie_123", "post_auth_cookie_456"}
LOGGED_OUT_SESSIONS = set()
ROTATED_REFRESH_TOKENS = set()


class AuthServerHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass  # Quiet logging

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        query = parse_qs(parsed.query)

        if path == "/oauth/authorize":
            redirect_uri = query.get("redirect_uri", [""])[0]
            state = query.get("state", [""])[0]

            # Redirect URI manipulation check
            if "attacker" in redirect_uri or "unregistered" in redirect_uri:
                if MODE == "before":
                    # Vulnerability: Accepts unregistered redirect URI
                    self.send_response(302)
                    self.send_header("Location", f"{redirect_uri}?code=auth_code_unreg&state={state}")
                    self.end_headers()
                    return
                else:
                    self.send_response(400)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(b'{"error": "invalid_redirect_uri"}')
                    return

            self.send_response(302)
            self.send_header("Location", f"http://127.0.0.1:8085/oauth/callback?code=valid_auth_code_123&state={state}")
            self.end_headers()

        elif path == "/oauth/callback":
            state = query.get("state", [""])[0]
            if MODE == "before":
                # Vulnerability: Replaying used state is allowed
                self.send_response(200)
                self.send_header("Referrer-Policy", "unsafe-url")
                self.end_headers()
                self.wfile.write(b'{"status": "callback_accepted"}')
            else:
                if state in USED_STATES:
                    self.send_response(400)
                    self.end_headers()
                    self.wfile.write(b'{"error": "state_already_used"}')
                else:
                    USED_STATES.add(state)
                    self.send_response(200)
                    self.send_header("Referrer-Policy", "no-referrer")
                    self.end_headers()
                    self.wfile.write(b'{"status": "callback_accepted"}')

        elif path == "/api/read-only-route":
            if MODE == "after":
                # Throttling defense
                self.send_response(429)
                self.send_header("Content-Type", "application/json")
                self.send_header("Retry-After", "30")
                self.end_headers()
                self.wfile.write(b'{"error": "rate_limit_exceeded"}')
            else:
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"data": "read_data_ok"}')

        elif path == "/api/protected":
            cookie_header = self.headers.get("Cookie", "")
            if "session=" in cookie_header:
                if MODE == "before":
                    # Vulnerability: accepts session even after logout
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(b'{"protected": "secret_content"}')
                else:
                    if any(s in cookie_header for s in LOGGED_OUT_SESSIONS) or not any(s in cookie_header for s in VALID_SESSIONS):
                        self.send_response(401)
                        self.end_headers()
                        self.wfile.write(b'{"error": "session_expired"}')
                    else:
                        self.send_response(200)
                        self.send_header("Content-Type", "application/json")
                        self.end_headers()
                        self.wfile.write(b'{"protected": "secret_content"}')
            else:
                self.send_response(401)
                self.end_headers()

        elif path == "/login":
            self.send_response(200)
            self.send_header("Set-Cookie", "session=pre_auth_cookie_123; Path=/")
            self.end_headers()
            self.wfile.write(b'{"login": "form"}')

        elif path == "/external":
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"ok")

        elif path == "/api/validate-id-token":
            auth = self.headers.get("Authorization", "")
            if "Bearer " in auth:
                if MODE == "before":
                    # Vulnerability: accepts tampered ID tokens
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(b'{"sub": "user_123"}')
                else:
                    token = auth.split("Bearer ", 1)[1]
                    if token != "header.payload.signature":
                        self.send_response(401)
                        self.end_headers()
                        self.wfile.write(b'{"error": "invalid_signature"}')
                    else:
                        self.send_response(200)
                        self.end_headers()
                        self.wfile.write(b'{"sub": "user_123"}')
            else:
                self.send_response(401)
                self.end_headers()

        else:
            self.send_response(404)
            self.end_headers()

    def do_POST(self):
        parsed = urlparse(self.path)
        path = parsed.path
        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length).decode("utf-8") if length > 0 else ""

        if path == "/oauth/token":
            form = parse_qs(body)
            grant_type = form.get("grant_type", [""])[0]

            if grant_type == "authorization_code":
                code_verifier = form.get("code_verifier", [""])[0]
                if MODE == "before":
                    # Vulnerability: Returns tokens even if code_verifier omitted/mismatched
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(json.dumps({
                        "access_token": "token_abc_123",
                        "refresh_token": "refresh_abc_123",
                        "id_token": "header.payload.signature"
                    }).encode())
                else:
                    if not code_verifier or "corrupted" in code_verifier:
                        self.send_response(400)
                        self.end_headers()
                        self.wfile.write(b'{"error": "invalid_grant"}')
                    else:
                        self.send_response(200)
                        self.send_header("Content-Type", "application/json")
                        self.end_headers()
                        self.wfile.write(json.dumps({
                            "access_token": "token_abc_123",
                            "refresh_token": "refresh_abc_123",
                            "id_token": "header.payload.signature"
                        }).encode())

            elif grant_type == "refresh_token":
                refresh_token = form.get("refresh_token", [""])[0]
                if MODE == "before":
                    # Vulnerability: Accepts stale rotated token
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(json.dumps({"access_token": "token_new", "refresh_token": "refresh_new"}).encode())
                else:
                    if refresh_token in ROTATED_REFRESH_TOKENS:
                        self.send_response(400)
                        self.end_headers()
                        self.wfile.write(b'{"error": "token_revoked"}')
                    else:
                        ROTATED_REFRESH_TOKENS.add(refresh_token)
                        self.send_response(200)
                        self.send_header("Content-Type", "application/json")
                        self.end_headers()
                        self.wfile.write(json.dumps({"access_token": "token_new", "refresh_token": "refresh_new"}).encode())

        elif path == "/api/write-route":
            if MODE == "before":
                # Vulnerability: Allows write using read-only API key
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"status": "written_successfully"}')
            else:
                self.send_response(403)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"error": "insufficient_scope"}')

        elif path == "/login":
            self.send_response(200)
            self.send_header("Set-Cookie", "session=post_auth_cookie_456; Path=/")
            self.end_headers()
            self.wfile.write(b'{"status": "login_success"}')

        elif path == "/logout":
            cookie_header = self.headers.get("Cookie", "")
            if "post_auth_cookie_456" in cookie_header:
                LOGGED_OUT_SESSIONS.add("post_auth_cookie_456")
            self.send_response(200)
            self.send_header("Set-Cookie", "session=; Max-Age=0; Path=/")
            self.end_headers()
            self.wfile.write(b'{"status": "logged_out"}')

        elif path == "/api/change-email":
            origin = self.headers.get("Origin", "")
            if MODE == "before":
                # Vulnerability: Accepts cross-origin state change without CSRF token
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b'{"email": "changed"}')
            else:
                if "attacker" in origin:
                    self.send_response(403)
                    self.end_headers()
                    self.wfile.write(b'{"error": "csrf_detected"}')
                else:
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(b'{"email": "changed"}')

        else:
            self.send_response(404)
            self.end_headers()


def run_server(port=8085):
    server = HTTPServer(("127.0.0.1", port), AuthServerHandler)
    server.serve_forever()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--mode", default="before", choices=["before", "after"])
    parser.add_argument("--port", type=int, default=8085)
    args = parser.parse_args()
    MODE = args.mode
    run_server(args.port)
