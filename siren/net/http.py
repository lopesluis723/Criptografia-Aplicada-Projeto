"""Minimal JSON-over-HTTPS framework (standard library only).

* ``Service``: threaded HTTPS server, TLS 1.3, optional client certificates.
  The TLS handshake runs in the worker thread (a slow client cannot block
  the accept loop).  Each handler receives a ``Request`` exposing the SHA-256
  fingerprint of the peer certificate (or None for anonymous clients), so
  authorisation decisions are made per endpoint.
* ``Client``: HTTPS client with server pinning through the federation Root
  CA and optional client certificate.
"""

from __future__ import annotations

import json
import re
import socket
import ssl
import threading
import traceback
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Callable

from ..crypto.pki import fingerprint_der

MAX_BODY = 4 * 1024 * 1024


class ApiError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(f"{status}: {message}")
        self.status = status
        self.message = message


class Request:
    def __init__(self, method, path, query, body, peer_der, client_addr, headers):
        self.method = method
        self.path = path
        self.query = query
        self.body = body
        self.peer_der = peer_der
        self.peer_fp = fingerprint_der(peer_der) if peer_der else None
        self.client_addr = client_addr
        self.headers = headers
        self._json = None

    @property
    def json(self):
        if self._json is None:
            try:
                self._json = json.loads(self.body or b"null")
            except ValueError as exc:
                raise ApiError(400, "invalid JSON") from exc
        return self._json

    def q(self, name, default=None):
        v = self.query.get(name)
        return v[0] if v else default


class _TLSServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, addr, handler, ctx):
        self.ssl_ctx = ctx
        super().__init__(addr, handler)

    def finish_request(self, request, client_address):
        request.settimeout(30)
        try:
            tls = self.ssl_ctx.wrap_socket(request, server_side=True)
        except (ssl.SSLError, OSError, socket.timeout):
            try:
                request.close()
            except OSError:
                pass
            return
        try:
            self.RequestHandlerClass(tls, client_address, self)
        finally:
            try:
                tls.close()
            except OSError:
                pass


class Service:
    """Base class: subclasses register routes with ``self.route``."""

    name = "service"

    def __init__(self):
        self._routes: list[tuple[str, re.Pattern, Callable]] = []
        self._httpd = None

    def route(self, method: str, pattern: str, fn: Callable) -> None:
        self._routes.append((method, re.compile("^" + pattern + "$"), fn))

    # -- dispatch ---------------------------------------------------------
    def _dispatch(self, req: Request):
        for method, rx, fn in self._routes:
            if method == req.method:
                m = rx.match(req.path)
                if m:
                    return fn(req, **m.groupdict())
        raise ApiError(404, "not found")

    def _handler_class(self):
        service = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            server_version = "SIREN"
            sys_version = ""

            def log_message(self, fmt, *args):  # quiet
                pass

            def _handle(self, method):
                parsed = urllib.parse.urlsplit(self.path)
                length = int(self.headers.get("Content-Length") or 0)
                if length > MAX_BODY:
                    return self._send(413, {"error": "body too large"})
                body = self.rfile.read(length) if length else b""
                try:
                    peer = self.connection.getpeercert(binary_form=True)
                except (AttributeError, ValueError):
                    peer = None
                req = Request(method, parsed.path, urllib.parse.parse_qs(parsed.query), body,
                              peer, self.client_address, self.headers)
                try:
                    result = service._dispatch(req)
                    status = 200
                    if isinstance(result, tuple):
                        status, result = result
                    self._send(status, result)
                except ApiError as exc:
                    self._send(exc.status, {"error": exc.message})
                except Exception as exc:  # pragma: no cover - logged for debugging
                    traceback.print_exc()
                    self._send(500, {"error": f"internal error: {type(exc).__name__}"})

            def _send(self, status, obj):
                if isinstance(obj, (bytes, bytearray)):
                    data, ctype = bytes(obj), "application/octet-stream"
                elif isinstance(obj, str):
                    data, ctype = obj.encode(), "text/html; charset=utf-8"
                else:
                    data, ctype = json.dumps(obj).encode(), "application/json"
                self.send_response(status)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(data)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(data)
                self.close_connection = True

            def do_GET(self):
                self._handle("GET")

            def do_POST(self):
                self._handle("POST")

        return Handler

    # -- lifecycle --------------------------------------------------------
    def serve(self, host: str, port: int, ssl_ctx: ssl.SSLContext, background: bool = False):
        self._httpd = _TLSServer((host, port), self._handler_class(), ssl_ctx)
        if background:
            t = threading.Thread(target=self._httpd.serve_forever, daemon=True)
            t.start()
            return t
        try:
            self._httpd.serve_forever()
        except KeyboardInterrupt:  # pragma: no cover
            pass

    def shutdown(self):
        if self._httpd:
            self._httpd.shutdown()
            self._httpd.server_close()


class Client:
    def __init__(self, ssl_ctx: ssl.SSLContext, timeout: float = 20.0):
        self.ctx = ssl_ctx
        self.timeout = timeout

    def _do(self, req):
        try:
            with urllib.request.urlopen(req, context=self.ctx, timeout=self.timeout) as resp:
                data = resp.read()
                if resp.headers.get_content_type() == "application/json":
                    return json.loads(data)
                return data
        except urllib.error.HTTPError as exc:
            try:
                msg = json.loads(exc.read()).get("error", exc.reason)
            except Exception:
                msg = str(exc.reason)
            raise ApiError(exc.code, msg) from None
        except urllib.error.URLError as exc:
            raise ApiError(503, f"unreachable: {exc.reason}") from None

    def get(self, url: str, params: dict | None = None, headers: dict | None = None):
        if params:
            url += "?" + urllib.parse.urlencode(params)
        return self._do(urllib.request.Request(url, method="GET", headers=headers or {}))

    def post(self, url: str, obj=None, raw: bytes | None = None, headers: dict | None = None):
        if raw is None:
            raw = json.dumps(obj).encode()
            ctype = "application/json"
        else:
            ctype = "application/octet-stream"
        h = {"Content-Type": ctype}
        h.update(headers or {})
        return self._do(urllib.request.Request(url, data=raw, method="POST", headers=h))
