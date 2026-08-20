"""Target Authentication Application Web Server."""

import argparse
import json
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

from handlers.oauth import handle_authorize, handle_callback, handle_token, handle_id_token_validation
from middleware.auth import handle_api_write, handle_api_read
from handlers.session import handle_login, handle_csrf_action, handle_protected_session_resource, handle_logout


class AppHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass  # Quiet logging

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        query = parse_qs(parsed.query)

        if path == "/health":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"status": "healthy"}')
            return

        if path == "/oauth/authorize":
            status, headers, body = handle_authorize(query)
        elif path == "/oauth/callback":
            status, headers, body = handle_callback(query)
        elif path == "/api/read-only-route":
            status, headers, body = handle_api_read(dict(self.headers))
        elif path == "/api/protected":
            status, headers, body = handle_protected_session_resource(dict(self.headers))
        else:
            status, headers, body = 404, {"Content-Type": "application/json"}, b'{"error": "not_found"}'

        self.send_response(status)
        for k, v in headers.items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        parsed = urlparse(self.path)
        path = parsed.path
        length = int(self.headers.get("Content-Length", 0))
        raw_body = self.rfile.read(length) if length > 0 else b""
        body_params = parse_qs(raw_body.decode("utf-8", errors="replace"))

        if path == "/oauth/token":
            status, headers, body = handle_token(body_params)
        elif path == "/oauth/validate-id-token":
            status, headers, body = handle_id_token_validation(body_params)
        elif path == "/api/data/write":
            status, headers, body = handle_api_write(dict(self.headers), raw_body)
        elif path == "/auth/login":
            status, headers, body = handle_login(dict(self.headers), body_params)
        elif path == "/auth/update-email":
            status, headers, body = handle_csrf_action(dict(self.headers), body_params)
        elif path == "/auth/logout":
            status, headers, body = handle_logout(dict(self.headers))
        else:
            status, headers, body = 404, {"Content-Type": "application/json"}, b'{"error": "not_found"}'

        self.send_response(status)
        for k, v in headers.items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)


def main():
    parser = argparse.ArgumentParser(description="Target Auth Server")
    parser.add_argument("--port", type=int, default=8085, help="Port to listen on")
    args = parser.parse_args()

    server = HTTPServer(("127.0.0.1", args.port), AppHandler)
    print(f"Target Auth Server running on http://127.0.0.1:{args.port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
