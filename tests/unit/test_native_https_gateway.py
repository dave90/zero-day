"""The target HTTPS tunnel inspects SNI, Host, and path before any pinned dial."""
from __future__ import annotations

import ipaddress
import socket
import ssl
import threading
from contextlib import ExitStack
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from zero.container.native_egress import GatewayEndpoint, ScopeGateway
from zero.orchestrator.frozen_scope import Origin, freeze_pentest_md


ORIGIN = Origin("https", "allowed.test", 443)


class _Target(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        self.server.visits.append((self.path, self.headers.get("Host")))
        if self.path == "/instance/redirect":
            self.send_response(302)
            self.send_header("Location", "https://excluded.test:443/instance/redirected")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        body = b"allowed HTTPS fixture"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args: object) -> None:
        pass


class _Server(ThreadingHTTPServer):
    def __init__(self, cert: str, key: str) -> None:
        super().__init__(("127.0.0.1", 0), _Target)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        self.socket = context.wrap_socket(self.socket, server_side=True)
        self.visits: list[tuple[str, str | None]] = []

    def __enter__(self):
        self.thread = threading.Thread(target=self.serve_forever, daemon=True)
        self.thread.start()
        return self

    def __exit__(self, *_args):
        self.shutdown()
        self.server_close()
        self.thread.join(timeout=5)


def _fixture_certificate(tmp_path, host: str = ORIGIN.host) -> tuple[str, str, ssl.SSLContext]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)])
    now = datetime.now(UTC)
    try:
        subject_name = x509.IPAddress(ipaddress.ip_address(host))
    except ValueError:
        subject_name = x509.DNSName(host)
    cert = (
        x509.CertificateBuilder().subject_name(name).issuer_name(name)
        .public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(x509.SubjectAlternativeName([subject_name]),
                       critical=False)
        .sign(key, hashes.SHA256())
    )
    cert_path = tmp_path / "fixture.pem"
    key_path = tmp_path / "fixture.key"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ))
    client = ssl.create_default_context(cadata=cert_path.read_text())
    return str(cert_path), str(key_path), client


@pytest.fixture
def proxy(tmp_path):
    cert, key, upstream_context = _fixture_certificate(tmp_path)
    engagement = tmp_path / "engagement"
    engagement.mkdir()
    (engagement / "pentest.md").write_text(
        "# Scope\n```zero-scope\n"
        '{"version":2,"allow":[{"origin":"https://allowed.test:443",'
        '"path_prefix":"/instance/"}],"exclude":[{"origin":'
        '"https://allowed.test:443","path_prefix":"/instance/private/"}]}\n```\n'
    )
    frozen = freeze_pentest_md(engagement, tmp_path / "snapshot")
    with ExitStack() as stack:
        target = stack.enter_context(_Server(cert, key))
        gateway = stack.enter_context(ScopeGateway(
            frozen, {ORIGIN: GatewayEndpoint("127.0.0.1", target.server_port)},
            upstream_tls_context=upstream_context,
        ))
        yield gateway, target


def _connect(gateway: ScopeGateway, *, authority: str = "allowed.test:443",
             sni: str | None = "allowed.test", verify: bool = True) -> ssl.SSLSocket:
    raw = socket.create_connection(("127.0.0.1", gateway.port), 3)
    raw.settimeout(3)
    raw.sendall(f"CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n".encode())
    response = b""
    while b"\r\n\r\n" not in response:
        response += raw.recv(4096)
    assert response.startswith(b"HTTP/1.1 200"), response
    assert gateway.target_tls is not None
    if verify:
        context = ssl.create_default_context(cadata=gateway.target_tls.ca_pem.decode())
    else:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    if sni is None:
        context.check_hostname = False
    return context.wrap_socket(raw, server_hostname=sni)


def _request(gateway: ScopeGateway, path: str, *, host: str = "allowed.test") -> bytes:
    with _connect(gateway) as client:
        client.sendall(f"GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
        response = bytearray()
        while chunk := client.recv(65536):
            response.extend(chunk)
        return bytes(response)


def test_target_https_path_and_host_are_checked_before_upstream(proxy):
    gateway, target = proxy
    assert b" 403 " in _request(gateway, "/instance/private/secret").split(b"\r\n", 1)[0]
    assert b" 403 " in _request(gateway, "/sibling/").split(b"\r\n", 1)[0]
    assert b" 403 " in _request(gateway, "/instance/home", host="excluded.test")
    assert b" 403 " in _request(gateway, "/instance/home", host="allowed.test:443/evil")
    assert b" 403 " in _request(gateway, "/instance/home", host="ALLOWED.TEST")
    assert b" 403 " in _request(gateway, "https://excluded.test:443/instance/home")
    assert target.visits == []
    response = _request(gateway, "/instance/home")
    assert b" 200 " in response.split(b"\r\n", 1)[0]
    assert b"allowed HTTPS fixture" in response
    assert target.visits == [("/instance/home", "allowed.test:443")]


def test_target_https_rejects_other_sni_and_authority(proxy):
    gateway, target = proxy
    with pytest.raises((ssl.SSLError, OSError)):
        _connect(gateway, sni="excluded.test", verify=False)
    with pytest.raises((ssl.SSLError, OSError)):
        _connect(gateway, sni=None)
    raw = socket.create_connection(("127.0.0.1", gateway.port), 3)
    with raw:
        raw.sendall(b"CONNECT excluded.test:443 HTTP/1.1\r\n\r\n")
        assert b" 403 " in raw.recv(4096).split(b"\r\n", 1)[0]
    assert target.visits == []


def test_ip_literal_https_client_without_sni_uses_ip_san_and_exact_host(tmp_path):
    origin = Origin("https", "127.0.0.1", 443)
    cert, key, upstream_context = _fixture_certificate(tmp_path, host=origin.host)
    engagement = tmp_path / "engagement"
    engagement.mkdir()
    (engagement / "pentest.md").write_text(
        '```zero-scope\n{"version":1,"allow":["https://127.0.0.1:443"],'
        '"exclude":[]}\n```\n'
    )
    frozen = freeze_pentest_md(engagement, tmp_path / "snapshot")
    with ExitStack() as stack:
        target = stack.enter_context(_Server(cert, key))
        gateway = stack.enter_context(ScopeGateway(
            frozen, {origin: GatewayEndpoint("127.0.0.1", target.server_port)},
            upstream_tls_context=upstream_context,
        ))
        with _connect(gateway, authority="127.0.0.1:443", sni="127.0.0.1") as client:
            client.sendall(
                b"GET /ip HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
            )
            response = bytearray()
            while chunk := client.recv(65536):
                response.extend(chunk)
        assert b" 200 " in response.split(b"\r\n", 1)[0]
        assert target.visits == [("/ip", "127.0.0.1:443")]


def test_target_https_rejects_duplicate_host_and_untrusted_upstream(proxy):
    gateway, target = proxy
    with _connect(gateway) as client:
        client.sendall(
            b"GET /instance/home HTTP/1.1\r\nHost: allowed.test\r\n"
            b"Host: excluded.test\r\nConnection: close\r\n\r\n"
        )
        assert b" 403 " in client.recv(4096).split(b"\r\n", 1)[0]
    assert target.visits == []
    gateway.upstream_tls_context = ssl.create_default_context()
    assert b" 502 " in _request(gateway, "/instance/home").split(b"\r\n", 1)[0]
    assert target.visits == []
