#!/usr/bin/env python3
"""Loopback-only, disposable API fixture for authorized ScopeAudit acceptance runs."""
import argparse
import json
from html import escape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit


def handler(fixed):
    class Fixture(BaseHTTPRequestHandler):
        notes = {}

        def log_message(self, *_):
            pass

        def reply(self, status, body, content_type="application/json"):
            data = body.encode()
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            if fixed and urlsplit(self.path).path in {"/fixtures/headers", "/fixtures/reflect"}:
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Referrer-Policy", "strict-origin-when-cross-origin")
            self.end_headers()
            self.wfile.write(data)

        def authorized(self):
            return self.headers.get("Authorization") in {
                "Bearer owner-demo-token", "Bearer peer-demo-token"}

        def do_GET(self):
            if urlsplit(self.path).path == "/fixtures/public-leak":
                if not fixed or self.headers.get("Authorization") == "Bearer owner-demo-token":
                    return self.reply(200, '{"id":"publicleak"}')
                return self.reply(401, "{}")
            if not self.authorized():
                return self.reply(401, "{}")
            uri = urlsplit(self.path)
            if uri.path == "/fixtures/item1":
                owner = self.headers.get("Authorization") == "Bearer owner-demo-token"
                allowed = owner or not fixed
                return self.reply(200 if allowed else 403,
                                  '{"id":"item1"}' if allowed else "{}")
            if uri.path == "/fixtures/search":
                value = parse_qs(uri.query).get("q", [""])[0]
                hidden = not fixed and "' AND " in value
                return self.reply(200, "{}" if hidden else '{"name":"fixturemarker"}')
            if uri.path == "/fixtures/reflect":
                value = parse_qs(uri.query).get("q", [""])[0]
                return self.reply(200, "<main>" + (escape(value) if fixed else value) + "</main>", "text/html")
            if uri.path == "/fixtures/headers":
                return self.reply(200, '{"ok":true}')
            if uri.path.startswith("/fixtures/notes/"):
                note = self.notes.get(uri.path.rsplit("/", 1)[-1])
                if note is None:
                    return self.reply(404, "{}")
                return self.reply(200, escape(note) if fixed else note, "text/html")
            return self.reply(404, "{}")

        def do_POST(self):
            if not self.authorized() or self.path not in {"/fixtures/notes", "/fixtures/search-json"}:
                return self.reply(403, "{}")
            size = int(self.headers.get("Content-Length", "0"))
            if size > 4096:
                return self.reply(413, "{}")
            try:
                body = json.loads(self.rfile.read(size))
                value = body["q" if self.path == "/fixtures/search-json" else "body"]
                if not isinstance(value, str) or len(value) > 512:
                    raise ValueError
            except (ValueError, KeyError, TypeError):
                return self.reply(400, "{}")
            if self.path == "/fixtures/search-json":
                hidden = not fixed and "' AND " in value
                return self.reply(200, "{}" if hidden else '{"name":"fixturemarker"}')
            self.notes["fixture1"] = value
            return self.reply(201, '{"id":"fixture1"}')

        def do_DELETE(self):
            if not self.authorized() or self.path != "/fixtures/notes/fixture1":
                return self.reply(403, "{}")
            self.notes.pop("fixture1", None)
            return self.reply(204, "")

    return Fixture


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--fixed", action="store_true")
    args = parser.parse_args()
    with ThreadingHTTPServer(("127.0.0.1", args.port), handler(args.fixed)) as server:
        print("Local fixture ready on", server.server_address, flush=True)
        server.serve_forever()


if __name__ == "__main__":
    main()
