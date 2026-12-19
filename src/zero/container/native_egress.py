"""Candidate host-side scoped HTTP gateway and networkless Docker stdio relay.

The host owns routes and scope; the actor container has ``--network none`` and
can reach only a root-owned localhost relay. HTTP parsing, provider API
continuity, and raw-socket tool parity still need release evidence before this
can become a production launcher.
"""
from __future__ import annotations

import base64
import hashlib
import http.client
import ipaddress
import json
import select
import socket
import subprocess
import threading
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Callable, Mapping
from urllib.parse import urlsplit

from zero.orchestrator.frozen_scope import (
    FrozenScope, Origin, ScopeError, TargetDecision, parse_scope, target_origin,
)


MAX_DATA = 64 * 1024
MAX_FRAME = 100_000
DecisionObserver = Callable[[str, str, bool], None]


@dataclass(frozen=True, slots=True)
class GatewayEndpoint:
    """Host-selected dial address; target routes require a literal IP."""

    host: str
    port: int

    def __post_init__(self) -> None:
        if not self.host or not 1 <= self.port <= 65535:
            raise ValueError("gateway endpoint requires a host and valid port")


class _GatewayHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    # CONNECT clients may send TLS bytes in the same write as their headers.
    # A buffered rfile can consume those bytes before the raw-socket tunnel.
    rbufsize = 0

    def do_GET(self) -> None:
        server: ScopeGateway = self.server
        self.close_connection = True
        endpoint = server.http_route(self.path)
        server.observe("GET", self.path, endpoint is not None)
        if endpoint is None:
            self._deny()
            return
        parts = urlsplit(self.path)
        path = parts.path or "/"
        if parts.query:
            path += "?" + parts.query
        upstream = http.client.HTTPConnection(endpoint.host, endpoint.port, timeout=10)
        try:
            # The absolute URL, not an actor-supplied Host header, determines
            # both the physical dial and authority seen by the target.
            upstream.request("GET", path, headers={"Host": parts.netloc})
            response = upstream.getresponse()
            body = response.read()
            self.send_response(response.status)
            for key, value in response.getheaders():
                if key.lower() in {"content-type", "location", "set-cookie"}:
                    self.send_header(key, value)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        except OSError:
            self.send_error(502, "scoped upstream unavailable")
        finally:
            upstream.close()

    def do_CONNECT(self) -> None:
        server: ScopeGateway = self.server
        endpoint = server.connect_route(self.path)
        server.observe("CONNECT", self.path, endpoint is not None)
        if endpoint is None:
            self._deny()
            return
        try:
            upstream = socket.create_connection((endpoint.host, endpoint.port), timeout=10)
        except OSError:
            self.send_error(502, "scoped upstream unavailable")
            return
        try:
            if not server.register_tunnel(self.connection, upstream):
                self.close_connection = True
                try:
                    self.connection.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                self.connection.close()
                return
            self.send_response(200, "Connection Established")
            self.end_headers()
            self.wfile.flush()
            self.close_connection = True
            peers = (self.connection, upstream)
            while True:
                ready, _, _ = select.select(peers, (), ())
                for source in ready:
                    data = source.recv(MAX_DATA)
                    if not data:
                        return
                    (upstream if source is self.connection else self.connection).sendall(data)
        except OSError:
            pass
        finally:
            server.unregister_tunnel(self.connection, upstream)
            upstream.close()

    def do_POST(self) -> None:
        self.server.observe("POST", self.path, False)
        self._deny()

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
    routes are separate explicit HTTPS CONNECT exceptions. Neither map is
    writable by the actor container. Only GET and CONNECT are implemented.
    """

    def __init__(
        self,
        scope: FrozenScope,
        target_routes: Mapping[Origin, GatewayEndpoint],
        provider_routes: Mapping[Origin, GatewayEndpoint] | None = None,
        *,
        observer: DecisionObserver | None = None,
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
        if any(origin.scheme != "https" or origin in scope.policy.excluded for origin in providers):
            raise ScopeError("provider CONNECT route conflicts with scope")
        if set(providers) & set(target_routes):
            raise ScopeError("provider route must not override a scoped target route")
        self.policy = scope.policy
        self.target_routes = dict(target_routes)
        self.provider_routes = providers
        self.observer = observer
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

    def connect_route(self, authority: str) -> GatewayEndpoint | None:
        url = "https://" + authority
        try:
            parts = urlsplit(url)
            if (not parts.hostname or not parts.port or parts.path or parts.query
                    or parts.fragment or parts.username is not None):
                return None
            if self.policy.classify_target(url) == TargetDecision.EXCLUDED:
                return None
        except (ScopeError, ValueError):
            return None
        origin = target_origin(url)
        return self.target_routes.get(origin) or self.provider_routes.get(origin)

    def start(self) -> ScopeGateway:
        if self._thread is not None:
            raise RuntimeError("scope gateway already started")
        self._thread = threading.Thread(target=self.serve_forever, daemon=True)
        self._thread.start()
        return self

    def close(self) -> None:
        with self._tunnels_lock:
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
