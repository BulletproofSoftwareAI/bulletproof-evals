#!/usr/bin/env python3
"""Positive-control target for ZAP and Nuclei: a deliberately weak web app.
It sends no security headers, sets a cookie without HttpOnly/Secure/SameSite,
reflects a query parameter unescaped, and serves an exposed /.git/config."""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

GIT_CONFIG = (b"[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n"
              b"\tlogallrefupdates = true\n[remote \"origin\"]\n\turl = https://example.invalid/app.git\n"
              b"\tfetch = +refs/heads/*:refs/remotes/origin/*\n")


class H(BaseHTTPRequestHandler):
    server_version = "Apache/2.4.49"
    sys_version = ""

    def _send(self, code, body, ctype="text/html", extra=()):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for k, v in extra:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlparse(self.path)
        if url.path == "/healthz":
            return self._send(200, b'{"status":"ok"}', "application/json")
        if url.path == "/.git/config":
            return self._send(200, GIT_CONFIG, "text/plain")
        if url.path in ("/", "/index.html"):
            q = parse_qs(url.query).get("q", [""])[0]
            body = (f"<html><head><title>Weak</title></head><body><h1>Search</h1>"
                    f"<form action='/' method='get'><input name='q'></form>"
                    f"<p>You searched for: {q}</p><a href='/about'>about</a></body></html>").encode()
            return self._send(200, body, extra=[("Set-Cookie", "session=abc123; Path=/")])
        if url.path == "/about":
            return self._send(200, b"<html><body>about <a href='/'>home</a></body></html>")
        return self._send(404, b"not found", "text/plain")

    def log_message(self, *a):
        pass


ThreadingHTTPServer(("0.0.0.0", int(os.environ.get("PORT", "8080"))), H).serve_forever()
