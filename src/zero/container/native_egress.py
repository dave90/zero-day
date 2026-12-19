"""Host-owned scoped HTTP gateway and networkless Docker stdio relay.

The host owns routes and scope; the actor container has ``--network none`` and
can reach only a root-owned localhost relay. HTTPS target and provider CONNECT
sessions are decrypted and checked before a pinned upstream dial.
"""
from __future__ import annotations

import base64
import hashlib
import http.client
import ipaddress
import json
import socket
import ssl
import subprocess
import threading
import time
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Callable, Mapping
from urllib.parse import urlsplit

from zero.orchestrator.frozen_scope import (
    FrozenScope, Origin, ScopeError, TargetDecision, parse_scope, target_origin,
)
from zero.container.native_tls import TargetTLSAuthority


MAX_DATA = 64 * 1024
MAX_FRAME = 100_000
MAX_REQUEST_BODY = 1024 * 1024
MAX_RESPONSE_BODY = 8 * 1024 * 1024
MAX_PROVIDER_REQUEST_BODY = 16 * 1024 * 1024
MAX_PROVIDER_RESPONSE_BODY = 128 * 1024 * 1024
MAX_PROVIDER_RESPONSE_HEAD = 64 * 1024
REQUEST_READ_TIMEOUT = 10.0
_HOP_BY_HOP = frozenset({
    "connection", "proxy-connection", "keep-alive", "proxy-authorization",
    "proxy-authenticate", "te", "trailer", "transfer-encoding", "upgrade",
})
_CODEX_PROVIDER_HOSTS = frozenset({"chatgpt.com", "api.openai.com"})
DecisionObserver = Callable[[str, str, bool], None]


@dataclass(frozen=True, slots=True)
class GatewayEndpoint:
    """Host-selected dial address; target routes require a literal IP."""

    host: str
    port: int

    def __post_init__(self) -> None:
        if not self.host or not 1 <= self.port <= 65535:
            raise ValueError("gateway endpoint requires a host and valid port")


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """Verify the scoped hostname while connecting only to its pinned address."""

    def __init__(self, origin: Origin, endpoint: GatewayEndpoint,
                 context: ssl.SSLContext, *, timeout: float = 10) -> None:
        super().__init__(origin.host, origin.port, timeout=timeout, context=context)
        self._endpoint = endpoint

    def connect(self) -> None:
        raw = socket.create_connection((self._endpoint.host, self._endpoint.port), self.timeout)
        try:
            self.sock = self._context.wrap_socket(raw, server_hostname=self.host)
        except BaseException:
            raw.close()
            raise


class _GatewayHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    # CONNECT clients may send TLS bytes in the same write as their headers.
    # A buffered rfile can consume those bytes before the raw-socket tunnel.
    rbufsize = 0

    def do_GET(self) -> None:
        self._forward_http()

    def do_HEAD(self) -> None:
        self._forward_http()

    def do_POST(self) -> None:
        self._forward_http()

    def do_PUT(self) -> None:
        self._forward_http()

    def do_PATCH(self) -> None:
        self._forward_http()

    def do_DELETE(self) -> None:
        self._forward_http()

    def do_OPTIONS(self) -> None:
        self._forward_http()

    def handle_expect_100(self) -> bool:
        # Reading a bounded body must happen before any upstream side effect.
        # Refuse the optional handshake rather than accepting unbounded input.
        self.send_error(417, "Expect: 100-continue is unsupported")
        self.close_connection = True
        return False

    def _request_body(self, *, limit: int = MAX_REQUEST_BODY) -> bytes | None:
        if self.headers.get_all("Transfer-Encoding"):
            self.send_error(501, "chunked request bodies are unsupported")
            return None
        lengths = self.headers.get_all("Content-Length", [])
        if len(lengths) > 1:
            self.send_error(400, "duplicate Content-Length")
            return None
        if not lengths:
            if self.command in {"POST", "PUT", "PATCH"}:
                self.send_error(411, "Content-Length required")
                return None
            return b""
        value = lengths[0].strip()
        if not value.isascii() or not value.isdecimal():
            self.send_error(400, "invalid Content-Length")
            return None
        try:
            length = int(value)
        except ValueError:
            self.send_error(400, "invalid Content-Length")
            return None
        if length > limit:
            self.send_error(413, "request body exceeds limit")
            return None
        deadline = time.monotonic() + REQUEST_READ_TIMEOUT
        body = bytearray()
        while len(body) < length:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                self.send_error(408, "request body timed out")
                return None
            self.connection.settimeout(remaining)
            try:
                chunk = self.rfile.read(min(length - len(body), MAX_DATA))
            except TimeoutError:
                self.send_error(408, "request body timed out")
                return None
            if not chunk:
                self.send_error(400, "incomplete request body")
                return None
            body.extend(chunk)
        return bytes(body)

    def _target_url(self) -> str | None:
        origin: Origin | None = getattr(self, "_tls_origin", None)
        if origin is None:
            return self.path
        # Inside CONNECT, only origin-form HTTP/1.1 with the original
        # authority is accepted. An absolute URL or second Host must not
        # change the selected virtual host after the TLS handshake.
        hosts = self.headers.get_all("Host", [])
        if (not self.path.startswith("/") or self.path.startswith("//")
                or "#" in self.path or len(hosts) != 1):
            return None
        try:
            authority = urlsplit("https://" + hosts[0])
            canonical = urlsplit(origin.url).netloc
            short = (f"[{origin.host}]" if ":" in origin.host else origin.host)
            accepted = {canonical} | ({short} if origin.port == 443 else set())
            if (hosts[0] not in accepted or authority.path or authority.query
                    or authority.fragment or authority.username is not None
                    or authority.password is not None):
                return None
            if target_origin("https://" + hosts[0]) != origin:
                return None
        except (ScopeError, ValueError):
            return None
        return origin.url + self.path

    def _forward_headers(self, body: bytes, url: str, *, websocket: bool = False
                         ) -> dict[str, str] | None:
        nominated = {item.strip().lower()
                     for field in ("Connection", "Proxy-Connection")
                     for value in self.headers.get_all(field, [])
                     for item in value.split(",")}
        excluded = _HOP_BY_HOP | nominated | {"host", "content-length", "expect"}
        headers: dict[str, str] = {}
        for name, value in self.headers.items():
            key = name.lower()
            if key in excluded:
                continue
            if key in headers:
                self.send_error(400, "duplicate forwarded header")
                return None
            headers[key] = value
        # Route authorization canonicalizes the origin, so forward that same
        # authority. A DNS trailing dot or mixed-case URL may otherwise reach
        # a different virtual host on the pinned endpoint.
        headers["host"] = urlsplit(target_origin(url).url).netloc
        if websocket:
            headers["connection"] = "Upgrade"
            headers["upgrade"] = "websocket"
        if self.headers.get_all("Content-Length") or body or self.command in {"POST", "PUT", "PATCH"}:
            headers["content-length"] = str(len(body))
        return headers

    def _forward_http(self) -> None:
        if getattr(self, "_tls_provider", False):
            self._forward_provider()
            return
        server: ScopeGateway = self.server
        self.close_connection = True
        url = self._target_url()
        origin: Origin | None = getattr(self, "_tls_origin", None)
        endpoint = (server.http_route(url) if origin is None else server.https_route(url)) if url else None
        server.observe(self.command, url or self.path, endpoint is not None)
        if endpoint is None:
            self._deny()
            return
        body = self._request_body()
        if body is None:
            return
        assert url is not None
        headers = self._forward_headers(body, url)
        if headers is None:
            return
        parts = urlsplit(url)
        path = parts.path or "/"
        if parts.query:
            path += "?" + parts.query
        upstream = (
            http.client.HTTPConnection(endpoint.host, endpoint.port, timeout=10)
            if origin is None else _PinnedHTTPSConnection(origin, endpoint, server.upstream_tls_context)
        )
        upstream_socket: socket.socket | None = None
        try:
            # Connect first; closing the gateway may win while this dial waits.
            # Registration prevents a late dial from sending after shutdown.
            upstream.connect()
            upstream_socket = upstream.sock
            if upstream_socket is None:
                raise OSError("upstream did not establish a socket")
            # The absolute URL, not an actor-supplied Host header, determines
            # both the physical dial and authority seen by the target.
            if not server.send_http_request(
                self.connection, upstream, self.command, path, body, headers,
            ):
                try:
                    self.connection.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                self.connection.close()
                return
            response = upstream.getresponse()
            response_body = response.read(MAX_RESPONSE_BODY + 1)
            if len(response_body) > MAX_RESPONSE_BODY:
                self.send_error(502, "scoped response exceeds limit")
                return
            self.send_response(response.status)
            response_connection = {item.strip().lower()
                                   for field in ("Connection", "Proxy-Connection")
                                   for value in response.headers.get_all(field, [])
                                   for item in value.split(",")}
            response_excluded = _HOP_BY_HOP | response_connection | {"content-length"}
            for key, value in response.getheaders():
                if key.lower() not in response_excluded:
                    self.send_header(key, value)
            if self.command == "HEAD":
                declared = response.getheader("Content-Length")
                self.send_header("Content-Length", declared or "0")
            else:
                self.send_header("Content-Length", str(len(response_body)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(response_body)
        except (OSError, http.client.HTTPException, ValueError):
            if not server.is_closing():
                self.send_error(502, "scoped upstream unavailable")
        finally:
            if upstream_socket is not None:
                server.unregister_tunnel(self.connection, upstream_socket)
            upstream.close()

    def _forward_provider(self) -> None:
        """Inspect one provider request, then stream its response without logging secrets."""
        server: ScopeGateway = self.server
        origin: Origin = self._tls_origin
        self.close_connection = True
        self._provider_response_started = False
        url = self._target_url()
        endpoint = server.provider_route(url) if url else None
        # Provider URL paths, headers and bodies can contain credentials. Only
        # the fixed service origin enters the decision stream.
        server.observe(self.command, origin.url, endpoint is not None)
        if endpoint is None:
            self._deny()
            return
        if self.request_version != "HTTP/1.1":
            self.send_error(505, "provider requests need HTTP/1.1")
            return
        upgrades = self.headers.get_all("Upgrade", [])
        websocket = bool(upgrades)
        connections = {value.strip().lower()
                       for header in self.headers.get_all("Connection", [])
                       for value in header.split(",")}
        if websocket and (self.command != "GET" or len(upgrades) != 1
                          or upgrades[0].lower().strip() != "websocket"
                          or "upgrade" not in connections):
            self.send_error(400, "unsupported provider upgrade")
            return
        body = self._request_body(limit=MAX_PROVIDER_REQUEST_BODY)
        if body is None:
            return
        if websocket and body:
            self.send_error(400, "provider websocket handshake cannot have a body")
            return
        assert url is not None
        headers = self._forward_headers(body, url, websocket=websocket)
        if headers is None:
            return
        if not websocket:
            headers["connection"] = "close"
        parts = urlsplit(url)
        path = parts.path or "/"
        if parts.query:
            path += "?" + parts.query
        upstream = _PinnedHTTPSConnection(origin, endpoint, server.upstream_tls_context)
        upstream_socket: socket.socket | None = None
        try:
            upstream.connect()
            upstream_socket = upstream.sock
            if upstream_socket is None:
                raise OSError("provider upstream did not establish a socket")
            if not server.send_http_request(
                self.connection, upstream, self.command, path, body, headers,
            ):
                return
            upstream_socket.settimeout(300)
            if websocket:
                self._stream_provider_websocket(upstream_socket, server)
            else:
                self._stream_provider_http(upstream)
        except Exception:
            if not self._provider_response_started and not server.is_closing():
                self.send_error(502, "provider upstream unavailable")
        finally:
            if upstream_socket is not None:
                server.unregister_tunnel(self.connection, upstream_socket)
            upstream.close()

    def _stream_provider_http(self, upstream: http.client.HTTPSConnection) -> None:
        response = upstream.getresponse()
        if response.status < 200:
            raise http.client.HTTPException("provider sent an unsupported informational response")
        excluded = _HOP_BY_HOP | {"content-length"}
        excluded |= {value.strip().lower()
                     for header in response.headers.get_all("Connection", [])
                     for value in header.split(",")}
        self.send_response(response.status, response.reason)
        for name, value in response.getheaders():
            if name.lower() not in excluded:
                self.send_header(name, value)
        body_allowed = self.command != "HEAD" and response.status not in {204, 304}
        if body_allowed:
            self.send_header("Transfer-Encoding", "chunked")
        else:
            self.send_header("Content-Length", "0")
        self.send_header("Connection", "close")
        self.end_headers()
        self._provider_response_started = True
        self.wfile.flush()
        if not body_allowed:
            return
        total = 0
        while data := response.read1(MAX_DATA):
            total += len(data)
            if total > MAX_PROVIDER_RESPONSE_BODY:
                return
            self.wfile.write(f"{len(data):x}\r\n".encode("ascii") + data + b"\r\n")
            self.wfile.flush()
        self.wfile.write(b"0\r\n\r\n")
        self.wfile.flush()

    def _stream_provider_websocket(self, upstream: socket.socket,
                                   server: ScopeGateway) -> None:
        response = bytearray()
        while b"\r\n\r\n" not in response:
            data = upstream.recv(min(MAX_DATA, MAX_PROVIDER_RESPONSE_HEAD - len(response)))
            if not data or len(response) + len(data) >= MAX_PROVIDER_RESPONSE_HEAD:
                raise http.client.HTTPException("provider websocket response head is invalid")
            response.extend(data)
        head, _, first_frames = bytes(response).partition(b"\r\n\r\n")
        lines = head.split(b"\r\n")
        if len(lines) < 2 or not lines[0].startswith(b"HTTP/1.1 "):
            raise http.client.HTTPException("provider websocket status is invalid")
        try:
            status = int(lines[0].split(b" ", 2)[1])
        except (IndexError, ValueError) as exc:
            raise http.client.HTTPException("provider websocket status is invalid") from exc
        fields: dict[str, str] = {}
        for line in lines[1:]:
            if not line or line[:1] in {b" ", b"\t"} or b":" not in line:
                raise http.client.HTTPException("provider websocket header is invalid")
            name, value = line.split(b":", 1)
            key = name.decode("ascii", "strict").lower()
            if key in fields and key in {"connection", "upgrade", "content-length",
                                         "transfer-encoding"}:
                raise http.client.HTTPException("duplicate provider websocket header")
            fields[key] = value.decode("latin-1").strip().lower()
        if status != 101:
            # Preserve denial/fallback bodies; a status-only response can
            # otherwise leave the app-server waiting for bytes we discarded.
            self._stream_provider_rejection(
                upstream, head + b"\r\n\r\n", first_frames, fields,
            )
            return
        if (fields.get("upgrade") != "websocket"
                or "upgrade" not in {item.strip() for item in
                                      fields.get("connection", "").split(",")}):
            raise http.client.HTTPException("provider websocket upgrade is invalid")
        self.wfile.write(response)
        self.wfile.flush()
        self._provider_response_started = True
        upstream.settimeout(None)
        self.connection.settimeout(None)

        def pump(source: socket.socket, destination: socket.socket) -> None:
            try:
                while not server.is_closing():
                    data = source.recv(MAX_DATA)
                    if not data:
                        break
                    destination.sendall(data)
            except OSError:
                pass
            finally:
                try:
                    destination.shutdown(socket.SHUT_WR)
                except OSError:
                    pass

        incoming = threading.Thread(target=pump, args=(upstream, self.connection), daemon=True)
        incoming.start()
        pump(self.connection, upstream)
        incoming.join(timeout=1)

    def _stream_provider_rejection(self, upstream: socket.socket, head: bytes,
                                   first_body: bytes, fields: dict[str, str]) -> None:
        length = fields.get("content-length")
        encoding = fields.get("transfer-encoding")
        if ((length is not None and not length.isdecimal())
                or (encoding is not None and encoding != "chunked")
                or (length is not None and encoding is not None)):
            raise http.client.HTTPException("provider rejection framing is invalid")
        self.wfile.write(head)
        self.wfile.flush()
        self._provider_response_started = True
        if length is not None:
            remaining = int(length)
            if remaining > MAX_PROVIDER_RESPONSE_BODY:
                return
            initial = first_body[:remaining]
            self.wfile.write(initial)
            self.wfile.flush()
            remaining -= len(initial)
            while remaining:
                data = upstream.recv(min(MAX_DATA, remaining))
                if not data:
                    return
                self.wfile.write(data)
                self.wfile.flush()
                remaining -= len(data)
            return
        if len(first_body) > MAX_PROVIDER_RESPONSE_BODY:
            return
        self.wfile.write(first_body)
        self.wfile.flush()
        total = len(first_body)
        if encoding == "chunked":
            pending = bytearray(first_body)

            def need(count: int) -> None:
                nonlocal total
                while len(pending) < count:
                    data = upstream.recv(min(MAX_DATA, count - len(pending)))
                    if not data:
                        raise http.client.HTTPException("incomplete provider chunked response")
                    total += len(data)
                    if total > MAX_PROVIDER_RESPONSE_BODY:
                        raise http.client.HTTPException("provider rejection exceeds limit")
                    pending.extend(data)
                    self.wfile.write(data)
                    self.wfile.flush()

            def line() -> bytes:
                while b"\r\n" not in pending:
                    if len(pending) >= MAX_PROVIDER_RESPONSE_HEAD:
                        raise http.client.HTTPException("provider chunk header exceeds limit")
                    need(len(pending) + 1)
                index = pending.index(b"\r\n")
                result = bytes(pending[:index])
                del pending[:index + 2]
                return result

            while True:
                size_text = line().split(b";", 1)[0]
                try:
                    size = int(size_text, 16)
                except ValueError as exc:
                    raise http.client.HTTPException("invalid provider chunk size") from exc
                if size < 0 or size > MAX_PROVIDER_RESPONSE_BODY - total:
                    raise http.client.HTTPException("provider chunk exceeds limit")
                if size == 0:
                    while line():
                        pass
                    return
                need(size + 2)
                if pending[size:size + 2] != b"\r\n":
                    raise http.client.HTTPException("invalid provider chunk terminator")
                del pending[:size + 2]
        # Without declared framing, HTTP/1.1 uses the upstream close as EOF.
        while total <= MAX_PROVIDER_RESPONSE_BODY:
            data = upstream.recv(MAX_DATA)
            if not data:
                return
            total += len(data)
            if total > MAX_PROVIDER_RESPONSE_BODY:
                return
            self.wfile.write(data)
            self.wfile.flush()

    def do_CONNECT(self) -> None:
        server: ScopeGateway = self.server
        if getattr(self, "_tls_origin", None) is not None:
            self._deny()
            return
        target_origin_ = server.target_tls_origin(self.path)
        if target_origin_ is not None:
            server.observe("CONNECT", self.path, True)
            self._serve_inspected_tls(target_origin_, provider=False)
            return
        provider_origin = server.provider_tls_origin(self.path)
        server.observe("CONNECT", server.connect_authority_label(self.path),
                       provider_origin is not None)
        if provider_origin is None:
            self._deny()
            return
        self._serve_inspected_tls(provider_origin, provider=True)

    def _serve_inspected_tls(self, origin: Origin, *, provider: bool) -> None:
        server: ScopeGateway = self.server
        assert server.tls_authority is not None
        raw = self.connection
        # wrap_socket takes ownership of the original descriptor. Keep a dup
        # registered so gateway.close can interrupt even a stalled handshake.
        monitor = raw.dup()
        if not server.register_tunnel(monitor, monitor):
            monitor.close()
            self.close_connection = True
            try:
                raw.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            raw.close()
            return
        self.close_connection = True
        try:
            self.send_response(200, "Connection Established")
            self.end_headers()
            self.wfile.flush()
            clear_rfile, clear_wfile = self.rfile, self.wfile
            raw.settimeout(10)
            tls = server.tls_authority.context(origin).wrap_socket(raw, server_side=True)
            tls.settimeout(300 if provider else 10)
            self.connection = tls
            self.rfile = tls.makefile("rb", self.rbufsize)
            self.wfile = tls.makefile("wb", self.wbufsize)
            clear_rfile.close()
            clear_wfile.close()
            self._tls_origin = origin
            self._tls_provider = provider
            self.close_connection = False
            while not self.close_connection and not server.is_closing():
                self.handle_one_request()
        except (OSError, ValueError):
            pass
        finally:
            self.close_connection = True
            server.unregister_tunnel(monitor, monitor)
            try:
                monitor.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            monitor.close()

    def _deny(self) -> None:
        self.close_connection = True
        body = b"egress denied"
        self.send_response(403)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args: object) -> None:
        pass


class ScopeGateway(ThreadingHTTPServer):
    """Host-only candidate proxy using a verified frozen exact-origin snapshot.

    Target routes must cover every non-excluded allowed origin exactly. Provider
    routes are separate explicit inspected HTTPS exceptions. Neither map is
    writable by the actor container. HTTP methods use bounded bodies.
    """

    def __init__(
        self,
        scope: FrozenScope,
        target_routes: Mapping[Origin, GatewayEndpoint],
        provider_routes: Mapping[Origin, GatewayEndpoint] | None = None,
        *,
        observer: DecisionObserver | None = None,
        upstream_tls_context: ssl.SSLContext | None = None,
    ) -> None:
        raw = scope.snapshot_path.read_bytes()
        if (raw != scope.text.encode("utf-8")
                or hashlib.sha256(raw).hexdigest() != scope.digest
                or parse_scope(scope.text) != scope.policy):
            raise ScopeError("gateway scope snapshot differs from frozen policy")
        expected = set(scope.policy.allowed) - set(scope.policy.excluded)
        if set(target_routes) != expected:
            raise ScopeError("gateway target routes must match non-excluded allowed origins")
        try:
            for endpoint in target_routes.values():
                ipaddress.ip_address(endpoint.host)
        except ValueError as exc:
            raise ScopeError("target gateway routes require pinned IP literals") from exc
        providers = dict(provider_routes or {})
        for origin, endpoint in providers.items():
            try:
                address = ipaddress.ip_address(endpoint.host)
            except ValueError as exc:
                raise ScopeError("provider routes require pre-resolved IP literals") from exc
            if origin.host in _CODEX_PROVIDER_HOSTS and not address.is_global:
                raise ScopeError("Codex provider routes require public IP literals")
        if any(origin.scheme != "https" or origin in scope.policy.excluded
               or any(rule.origin == origin for rule in scope.policy.path_excluded)
               for origin in providers):
            raise ScopeError("provider CONNECT route conflicts with scope")
        if set(providers) & set(target_routes):
            raise ScopeError("provider route must not override a scoped target route")
        self.policy = scope.policy
        self.target_routes = dict(target_routes)
        self.provider_routes = providers
        self.observer = observer
        https_origins = tuple(origin for origin in target_routes if origin.scheme == "https")
        all_tls_origins = https_origins + tuple(providers)
        self.tls_authority = TargetTLSAuthority(all_tls_origins) if all_tls_origins else None
        self.target_tls = self.tls_authority if https_origins else None
        self.upstream_tls_context = upstream_tls_context or ssl.create_default_context()
        self._thread: threading.Thread | None = None
        self._tunnels: set[socket.socket] = set()
        self._tunnels_lock = threading.Lock()
        self._closing = False
        super().__init__(("127.0.0.1", 0), _GatewayHandler)

    @property
    def port(self) -> int:
        return self.server_port

    def observe(self, method: str, target: str, allowed: bool) -> None:
        if self.observer is not None:
            self.observer(method, target, allowed)

    def register_tunnel(self, client: socket.socket, upstream: socket.socket) -> bool:
        with self._tunnels_lock:
            if self._closing:
                return False
            self._tunnels.update((client, upstream))
            return True

    def send_http_request(
        self, client: socket.socket, upstream: http.client.HTTPConnection,
        method: str, path: str, body: bytes, headers: dict[str, str],
    ) -> bool:
        """Register both sockets before sending, so shutdown can interrupt a write."""
        upstream_socket = upstream.sock
        if upstream_socket is None:
            raise OSError("upstream socket is not connected")
        with self._tunnels_lock:
            if self._closing:
                return False
            self._tunnels.update((client, upstream_socket))
        # A write can stall. Closing the registered socket interrupts it;
        # retaining the closed socket in upstream prevents a late reconnect.
        upstream.request(method, path, body=body or None, headers=headers)
        return True

    def is_closing(self) -> bool:
        with self._tunnels_lock:
            return self._closing

    def unregister_tunnel(self, client: socket.socket, upstream: socket.socket) -> None:
        with self._tunnels_lock:
            self._tunnels.difference_update((client, upstream))

    def http_route(self, url: str) -> GatewayEndpoint | None:
        try:
            parts = urlsplit(url)
            if (parts.scheme != "http" or self.policy.classify_target(url)
                    != TargetDecision.ALLOWED):
                return None
            return self.target_routes.get(target_origin(url))
        except (ScopeError, ValueError):
            return None

    def https_route(self, url: str) -> GatewayEndpoint | None:
        try:
            parts = urlsplit(url)
            if (parts.scheme != "https" or self.policy.classify_target(url)
                    != TargetDecision.ALLOWED):
                return None
            return self.target_routes.get(target_origin(url))
        except (ScopeError, ValueError):
            return None

    def target_tls_origin(self, authority: str) -> Origin | None:
        try:
            parts = urlsplit("https://" + authority)
            if (not parts.hostname or not parts.port or parts.path or parts.query
                    or parts.fragment or parts.username is not None
                    or parts.password is not None):
                return None
            origin = target_origin("https://" + authority)
        except (ScopeError, ValueError):
            return None
        if authority != urlsplit(origin.url).netloc:
            return None
        return origin if origin in self.target_routes and origin.scheme == "https" else None

    def provider_tls_origin(self, authority: str) -> Origin | None:
        try:
            parts = urlsplit("https://" + authority)
            if (not parts.hostname or not parts.port or parts.path or parts.query
                    or parts.fragment or parts.username is not None
                    or parts.password is not None):
                return None
            origin = target_origin("https://" + authority)
        except (ScopeError, ValueError):
            return None
        if authority != urlsplit(origin.url).netloc:
            return None
        return origin if origin in self.provider_routes else None

    def provider_route(self, url: str) -> GatewayEndpoint | None:
        try:
            if urlsplit(url).scheme != "https":
                return None
            return self.provider_routes.get(target_origin(url))
        except (ScopeError, ValueError):
            return None

    @staticmethod
    def connect_authority_label(authority: str) -> str:
        """Keep malformed CONNECT paths and credentials out of decision logs."""
        try:
            parts = urlsplit("https://" + authority)
            if (not parts.hostname or not parts.port or parts.path or parts.query
                    or parts.fragment or parts.username is not None
                    or parts.password is not None):
                return "<invalid-authority>"
            origin = target_origin("https://" + authority)
            if authority == urlsplit(origin.url).netloc:
                return authority
        except (ScopeError, ValueError):
            pass
        return "<invalid-authority>"

    def connect_route(self, authority: str) -> GatewayEndpoint | None:
        # Legacy callers can only obtain a route after TLS inspection. A raw
        # CONNECT dial must never return a provider endpoint.
        return None

    def start(self) -> ScopeGateway:
        if self._thread is not None:
            raise RuntimeError("scope gateway already started")
        self._thread = threading.Thread(target=self.serve_forever, daemon=True)
        self._thread.start()
        return self

    def close(self) -> None:
        with self._tunnels_lock:
            if self._closing:
                return
            self._closing = True
            tunnels = tuple(self._tunnels)
            self._tunnels.clear()
        for connection in tunnels:
            try:
                connection.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            connection.close()
        if self._thread is not None:
            self.shutdown()
            self._thread.join(timeout=5)
        self.server_close()
        if self.tls_authority is not None:
            self.tls_authority.close()

    def __enter__(self) -> ScopeGateway:
        return self.start()

    def __exit__(self, _type: object, _value: object, _tb: object) -> None:
        self.close()


class RelayError(RuntimeError):
    """The host-to-container egress byte channel is unavailable or malformed."""


class DockerExecEgressRelay:
    """Forward root relay frames to one fixed host gateway, never to caller URLs."""

    def __init__(self, container_name: str, gateway: ScopeGateway, *, port: int = 18080) -> None:
        if not 1 <= port <= 65535:
            raise ValueError("invalid local egress proxy port")
        self.container_name = container_name
        self.gateway = gateway
        self.port = port
        self.process: subprocess.Popen[bytes] | None = None
        self.sockets: dict[int, socket.socket] = {}
        self.sockets_lock = threading.Lock()
        self.output_lock = threading.Lock()
        self.ready = threading.Event()
        self.stopping = threading.Event()
        self.error: Exception | None = None
        self.reader: threading.Thread | None = None

    def _verify_container_boundary(self) -> None:
        result = subprocess.run(
            ["docker", "inspect", self.container_name],
            capture_output=True, text=True, timeout=10,
        )
        if result.returncode:
            raise RelayError("cannot inspect actor container boundary")
        try:
            config = json.loads(result.stdout)[0]["HostConfig"]
            safe = (
                config["NetworkMode"] == "none"
                and config["ReadonlyRootfs"] is True
                and config["Privileged"] is False
                and "ALL" in config["CapDrop"]
                and any(option.startswith("no-new-privileges")
                        for option in config["SecurityOpt"])
            )
        except (KeyError, IndexError, TypeError, ValueError) as exc:
            raise RelayError("actor container boundary inspect is malformed") from exc
        if not safe:
            raise RelayError("actor container lacks networkless read-only boundary")

    def start(self) -> DockerExecEgressRelay:
        if self.process is not None:
            raise RelayError("egress relay already started")
        self._verify_container_boundary()
        self.process = subprocess.Popen(
            ["docker", "exec", "-i", "--user", "0:0", self.container_name,
             "python3", "-u", "-m", "zero.container.egress_relay", "--port", str(self.port)],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        )
        self.reader = threading.Thread(target=self._read_frames, daemon=True)
        self.reader.start()
        if not self.ready.wait(10) or self.error is not None:
            self.close()
            raise RelayError("container egress relay did not start") from self.error
        return self

    def _send(self, kind: str, key: int, data: bytes | None = None) -> None:
        frame: dict[str, object] = {"type": kind, "id": key}
        if data is not None:
            frame["data"] = base64.b64encode(data).decode("ascii")
        encoded = json.dumps(frame, separators=(",", ":")).encode("ascii") + b"\n"
        with self.output_lock:
            assert self.process is not None and self.process.stdin is not None
            self.process.stdin.write(encoded)
            self.process.stdin.flush()

    def _pump_gateway(self, key: int, connection: socket.socket) -> None:
        try:
            while data := connection.recv(MAX_DATA):
                self._send("data", key, data)
        except (BrokenPipeError, OSError):
            pass
        finally:
            try:
                self._send("close", key)
            except (BrokenPipeError, OSError):
                pass
            with self.sockets_lock:
                self.sockets.pop(key, None)
            connection.close()

    def _drop_connection(self, key: int) -> None:
        with self.sockets_lock:
            connection = self.sockets.pop(key, None)
        if connection is not None:
            connection.close()

    def _read_frames(self) -> None:
        try:
            assert self.process is not None and self.process.stdout is not None
            while raw := self.process.stdout.readline(MAX_FRAME + 1):
                if len(raw) > MAX_FRAME:
                    raise RelayError("oversized container egress frame")
                frame = json.loads(raw)
                kind, key = frame["type"], frame["id"]
                if type(key) is not int or key < 0:
                    raise RelayError("invalid container egress frame ID")
                if kind == "ready" and key == 0:
                    self.ready.set()
                elif kind == "open" and key > 0:
                    connection = socket.create_connection(("127.0.0.1", self.gateway.port), 10)
                    with self.sockets_lock:
                        if key in self.sockets:
                            raise RelayError("duplicate egress connection ID")
                        self.sockets[key] = connection
                    threading.Thread(target=self._pump_gateway, args=(key, connection),
                                     daemon=True).start()
                elif kind == "data" and key > 0:
                    data = base64.b64decode(frame["data"], validate=True)
                    if len(data) > MAX_DATA:
                        raise RelayError("oversized egress data")
                    with self.sockets_lock:
                        connection = self.sockets.get(key)
                    if connection is not None:
                        try:
                            connection.sendall(data)
                        except OSError:
                            self._drop_connection(key)
                elif kind == "close" and key > 0:
                    with self.sockets_lock:
                        connection = self.sockets.get(key)
                    if connection is not None:
                        try:
                            connection.shutdown(socket.SHUT_WR)
                        except OSError:
                            self._drop_connection(key)
                else:
                    raise RelayError("unknown container egress frame")
            if not self.stopping.is_set():
                raise RelayError("container egress relay stopped")
        except Exception as exc:
            self.error = exc
            self.ready.set()
            if self.process is not None:
                self.process.terminate()

    def close(self) -> None:
        if self.process is None:
            return
        self.stopping.set()
        self.process.terminate()
        try:
            self.process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait(timeout=5)
        with self.sockets_lock:
            sockets = list(self.sockets.values())
            self.sockets.clear()
        for connection in sockets:
            connection.close()
        if self.reader is not None and self.reader is not threading.current_thread():
            self.reader.join(timeout=5)

    def __enter__(self) -> DockerExecEgressRelay:
        return self.start()

    def __exit__(self, _type: object, _value: object, _tb: object) -> None:
        self.close()
