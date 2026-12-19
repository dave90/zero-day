"""Provider CONNECT is inspected before a shared endpoint receives any HTTP request."""
from __future__ import annotations

import http.client
import socket
import ssl
import threading
from contextlib import ExitStack
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from tests.unit.test_native_https_gateway import _fixture_certificate
from zero.container.native_egress import GatewayEndpoint, ScopeGateway
from zero.orchestrator.frozen_scope import Origin, ScopeError, freeze_pentest_md


PROVIDER = Origin("https", "provider.test", 443)


class _Provider(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self) -> None:
        self.server.visits.append((self.path, self.headers.get("Host")))
        if self.path in {"/stream", "/stream-chunked"}:
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            if self.path == "/stream-chunked":
                self.send_header("Transfer-Encoding", "chunked")
            else:
                self.send_header("Content-Length", "13")
            self.end_headers()
            self.wfile.write(b"6\r\nfirst\n\r\n" if self.path == "/stream-chunked"
                             else b"first\n")
            self.wfile.flush()
            self.server.first_chunk.set()
            assert self.server.release_second.wait(5)
            self.wfile.write(b"7\r\nsecond\n\r\n0\r\n\r\n"
                             if self.path == "/stream-chunked" else b"second\n")
            self.wfile.flush()
            return
        if self.path in {"/ws", "/reject", "/reject-chunked"}:
            if self.path in {"/reject", "/reject-chunked"}:
                body = b"denied"
                self.send_response(403)
                if self.path == "/reject-chunked":
                    self.send_header("Transfer-Encoding", "chunked")
                else:
                    self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(b"6\r\ndenied\r\n0\r\n\r\n"
                                 if self.path == "/reject-chunked" else body)
                self.wfile.flush()
                return
            self.send_response(101, "Switching Protocols")
            self.send_header("Connection", "Upgrade")
            self.send_header("Upgrade", "websocket")
            self.end_headers()
            self.wfile.flush()
            assert self.connection.recv(4) == b"PING"
            self.connection.sendall(b"PONG")
            return
        body = b"provider fixture"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args: object) -> None:
        pass


class _Server(ThreadingHTTPServer):
    def __init__(self, cert: str, key: str) -> None:
        super().__init__(("127.0.0.1", 0), _Provider)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        self.socket = context.wrap_socket(self.socket, server_side=True)
        self.visits: list[tuple[str, str | None]] = []
        self.first_chunk = threading.Event()
        self.release_second = threading.Event()

    def __enter__(self):
        self.thread = threading.Thread(target=self.serve_forever, daemon=True)
        self.thread.start()
        return self

    def __exit__(self, *_args):
        self.release_second.set()
        self.shutdown()
        self.server_close()
        self.thread.join(timeout=5)


@pytest.fixture
def proxy(tmp_path):
    cert, key, upstream_context = _fixture_certificate(tmp_path, host=PROVIDER.host)
    engagement = tmp_path / "engagement"
    engagement.mkdir()
    (engagement / "pentest.md").write_text(
        '```zero-scope\n{"version":1,"allow":["http://target.test:80"],'
        '"exclude":["https://excluded.test:443"]}\n```\n'
    )
    frozen = freeze_pentest_md(engagement, tmp_path / "snapshot")
    decisions: list[tuple[str, str, bool]] = []
    with ExitStack() as stack:
        server = stack.enter_context(_Server(cert, key))
        gateway = stack.enter_context(ScopeGateway(
            frozen, {Origin("http", "target.test", 80): GatewayEndpoint("127.0.0.1", 80)},
            {PROVIDER: GatewayEndpoint("127.0.0.1", server.server_port)},
            upstream_tls_context=upstream_context,
            observer=lambda method, origin, allowed: decisions.append((method, origin, allowed)),
        ))
        yield gateway, server, decisions


def _connect(gateway: ScopeGateway, *, authority: str = "provider.test:443",
             sni: str = "provider.test", verify: bool = True) -> ssl.SSLSocket:
    raw = socket.create_connection(("127.0.0.1", gateway.port), 3)
    raw.settimeout(3)
    raw.sendall(f"CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n".encode())
    response = bytearray()
    while b"\r\n\r\n" not in response:
        response.extend(raw.recv(4096))
    assert response.startswith(b"HTTP/1.1 200"), response
    if verify:
        assert gateway.tls_authority is not None
        context = ssl.create_default_context(cadata=gateway.tls_authority.ca_pem.decode())
    else:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    return context.wrap_socket(raw, server_hostname=sni)


def _read_all(client: ssl.SSLSocket) -> bytes:
    result = bytearray()
    while chunk := client.recv(65536):
        result.extend(chunk)
    return bytes(result)


def test_shared_vhost_exclusion_and_provider_origin_privacy(proxy):
    gateway, server, decisions = proxy
    assert gateway.target_tls is None
    assert gateway.tls_authority is not None
    assert gateway.connect_route("provider.test:443") is None
    assert gateway.provider_tls_origin("provider.test:443") == PROVIDER
    with pytest.raises((ssl.SSLError, OSError)):
        _connect(gateway, sni="excluded.test", verify=False)
    with _connect(gateway) as client:
        client.sendall(b"GET /secret-token HTTP/1.1\r\nHost: excluded.test\r\n\r\n")
        assert b" 403 " in _read_all(client).split(b"\r\n", 1)[0]
    with _connect(gateway) as client:
        client.sendall(b"GET /secret-token HTTP/1.1\r\nHost: provider.test\r\n"
                       b"Host: excluded.test\r\n\r\n")
        assert b" 403 " in _read_all(client).split(b"\r\n", 1)[0]
    raw = socket.create_connection(("127.0.0.1", gateway.port), 3)
    with raw:
        raw.sendall(b"CONNECT excluded.test:443 HTTP/1.1\r\n\r\n")
        assert b" 403 " in raw.recv(4096).split(b"\r\n", 1)[0]
    raw = socket.create_connection(("127.0.0.1", gateway.port), 3)
    with raw:
        raw.sendall(b"CONNECT provider.test:443/private-token HTTP/1.1\r\n\r\n")
        assert b" 403 " in raw.recv(4096).split(b"\r\n", 1)[0]
    assert server.visits == []
    with _connect(gateway) as client:
        client.sendall(b"GET /secret-token HTTP/1.1\r\nHost: provider.test\r\n"
                       b"Authorization: Bearer private-value\r\n\r\n")
        assert b"provider fixture" in _read_all(client)
    assert server.visits == [("/secret-token", "provider.test:443")]
    assert "secret-token" not in str(decisions)
    assert "private-value" not in str(decisions)
    assert "private-token" not in str(decisions)
    assert ("CONNECT", "<invalid-authority>", False) in decisions


def test_production_provider_routes_reject_hostname_and_private_literal(tmp_path):
    engagement = tmp_path / "engagement"
    engagement.mkdir()
    (engagement / "pentest.md").write_text(
        '```zero-scope\n{"version":1,"allow":["http://target.test:80"],'
        '"exclude":[]}\n```\n'
    )
    frozen = freeze_pentest_md(engagement, tmp_path / "snapshot")
    target = {Origin("http", "target.test", 80): GatewayEndpoint("127.0.0.1", 80)}
    origin = Origin("https", "chatgpt.com", 443)
    for endpoint in (GatewayEndpoint("chatgpt.com", 443),
                     GatewayEndpoint("127.0.0.1", 443)):
        with pytest.raises(ScopeError, match="provider routes require|public IP"):
            ScopeGateway(frozen, target, {origin: endpoint})


def test_path_exclusion_conflicts_with_provider_route(tmp_path):
    engagement = tmp_path / "engagement"
    engagement.mkdir()
    (engagement / "pentest.md").write_text(
        '```zero-scope\n{"version":2,"allow":[{"origin":'
        '"http://target.test:80","path_prefix":"/instance/"}],'
        '"exclude":[{"origin":"https://provider.test:443",'
        '"path_prefix":"/secret/"}]}\n```\n'
    )
    frozen = freeze_pentest_md(engagement, tmp_path / "snapshot")
    with pytest.raises(ScopeError, match="conflicts with scope"):
        ScopeGateway(
            frozen, {Origin("http", "target.test", 80): GatewayEndpoint("127.0.0.1", 80)},
            {PROVIDER: GatewayEndpoint("127.0.0.1", 443)},
        )


def test_provider_upstream_tls_certificate_must_validate(proxy):
    gateway, server, _decisions = proxy
    gateway.upstream_tls_context = ssl.create_default_context()
    with _connect(gateway) as client:
        client.sendall(b"GET /untrusted HTTP/1.1\r\nHost: provider.test\r\n\r\n")
        assert b" 502 " in _read_all(client).split(b"\r\n", 1)[0]
    assert server.visits == []


def test_shutdown_interrupts_provider_send_without_waiting_for_write(proxy, monkeypatch):
    gateway, server, _decisions = proxy
    entered = threading.Event()
    release = threading.Event()
    closed = threading.Event()
    original = http.client.HTTPSConnection.request

    def paused_request(connection, *args, **kwargs):
        entered.set()
        assert release.wait(5)
        return original(connection, *args, **kwargs)

    monkeypatch.setattr("zero.container.native_egress._PinnedHTTPSConnection.request",
                        paused_request)
    with _connect(gateway) as client:
        client.sendall(b"GET /cancel HTTP/1.1\r\nHost: provider.test\r\n\r\n")
        assert entered.wait(3)

        def close_gateway():
            gateway.close()
            closed.set()

        thread = threading.Thread(target=close_gateway, daemon=True)
        thread.start()
        try:
            assert closed.wait(2), "shutdown waited for the stalled provider write"
        finally:
            release.set()
            thread.join(timeout=5)
    assert server.visits == []


@pytest.mark.parametrize("path", ["/stream", "/stream-chunked"])
def test_provider_sse_reaches_client_before_upstream_finishes(proxy, path):
    gateway, server, _decisions = proxy
    with _connect(gateway) as client:
        client.sendall(f"GET {path} HTTP/1.1\r\nHost: provider.test\r\n\r\n".encode())
        response = http.client.HTTPResponse(client)
        response.begin()
        assert response.status == 200
        assert response.getheader("Transfer-Encoding") == "chunked"
        assert server.first_chunk.wait(3)
        assert response.read1(6) == b"first\n"
        server.release_second.set()
        assert response.read() == b"second\n"


def test_provider_websocket_rejection_body_and_upgrade_shutdown(proxy):
    gateway, server, _decisions = proxy
    for path in ("/reject", "/reject-chunked", "/ws"):
        with _connect(gateway) as client:
            client.sendall((f"GET {path} HTTP/1.1\r\nHost: provider.test\r\n"
                            "Connection: Upgrade\r\nUpgrade: websocket\r\n"
                            "Sec-WebSocket-Key: test\r\n\r\n").encode())
            response = bytearray()
            while b"\r\n\r\n" not in response:
                data = client.recv(4096)
                assert data, (path, response)
                response.extend(data)
            if path.startswith("/reject"):
                response.extend(_read_all(client))
                assert b" 403 " in response.split(b"\r\n", 1)[0]
                assert b"denied" in response
                if path == "/reject-chunked":
                    assert response.endswith(b"0\r\n\r\n")
            else:
                assert b" 101 " in response.split(b"\r\n", 1)[0]
                client.sendall(b"PING")
                while b"PONG" not in response:
                    response.extend(client.recv(4096))
                gateway.close()
                try:
                    assert client.recv(1) == b""
                except (OSError, ssl.SSLError):
                    pass
    assert server.visits == [("/reject", "provider.test:443"),
                             ("/reject-chunked", "provider.test:443"),
                             ("/ws", "provider.test:443")]
