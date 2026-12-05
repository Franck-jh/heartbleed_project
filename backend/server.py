import hashlib
import json
import secrets
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs


MAX_REQUEST_BYTES = 4096
PRESENCE_TTL_SECONDS = 60
ACTIVE_VISITORS: dict[str, float] = {}


class SubmitHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        if self.path != "/api/presence":
            self._respond(404, "not found")
            return

        visitor_id = self._register_visitor()
        body = json.dumps({"activeVisitors": len(ACTIVE_VISITORS)}).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        cookie = (
            f"visitor_id={visitor_id}; Max-Age={PRESENCE_TTL_SECONDS}; "
            "Path=/; HttpOnly; SameSite=Lax"
        )
        if self.headers.get("X-Forwarded-Proto") == "https":
            cookie += "; Secure"
        self.send_header("Set-Cookie", cookie)
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self) -> None:
        if self.path != "/submit":
            self._respond(404, "not found")
            return

        if self.headers.get_content_type() != "application/x-www-form-urlencoded":
            self._respond(415, "unsupported content type")
            return

        try:
            content_length = int(self.headers.get("Content-Length", ""))
        except ValueError:
            self._respond(400, "invalid content length")
            return

        if content_length <= 0:
            self._respond(400, "empty request")
            return
        if content_length > MAX_REQUEST_BYTES:
            self._respond(413, "request too large")
            return

        raw_body = self.rfile.read(content_length)
        try:
            fields = parse_qs(
                raw_body.decode("utf-8"),
                keep_blank_values=True,
                strict_parsing=True,
            )
        except (UnicodeDecodeError, ValueError):
            self._respond(400, "invalid form data")
            return

        usernames = fields.get("username", [])
        passwords = fields.get("password", [])
        if len(usernames) != 1 or len(passwords) != 1:
            self._respond(400, "username and password are required")
            return

        username = usernames[0].strip()
        password = passwords[0]
        if not username or not password:
            self._respond(400, "username and password are required")
            return

        hashlib.scrypt(
            password.encode("utf-8"),
            salt=secrets.token_bytes(16),
            n=1 << 14,
            r=8,
            p=1,
            dklen=32,
        )
        self._respond(200, "received")

    def _register_visitor(self) -> str:
        now = time.monotonic()
        expired = [
            visitor_id
            for visitor_id, last_seen in ACTIVE_VISITORS.items()
            if now - last_seen >= PRESENCE_TTL_SECONDS
        ]
        for visitor_id in expired:
            del ACTIVE_VISITORS[visitor_id]

        visitor_id = ""
        for item in self.headers.get("Cookie", "").split(";"):
            name, separator, value = item.strip().partition("=")
            if separator and name == "visitor_id":
                visitor_id = value
                break

        if visitor_id not in ACTIVE_VISITORS:
            visitor_id = secrets.token_urlsafe(24)
        ACTIVE_VISITORS[visitor_id] = now
        return visitor_id

    def _respond(self, status: int, message: str) -> None:
        body = message.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    HTTPServer(("0.0.0.0", 8000), SubmitHandler).serve_forever()
