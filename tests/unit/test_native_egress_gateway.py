"""Frozen routing and CONNECT shutdown checks for the candidate host gateway."""
from __future__ import annotations

import http.client
import json
import socket
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from zero.container.egress_relay import _Relay
from zero.container.native_egress import (
    DockerExecEgressRelay, GatewayEndpoint, RelayError, ScopeGateway,
)
from zero.orchestrator.frozen_scope import Origin, ScopeError, freeze_pentest_md


def _frozen(tmp_path, *, allow: str = "http://allowed.test:8080"):
    engagement = tmp_path / "engagement"
    engagement.mkdir()
    (engagement / "pentest.md").write_text(
        '# Scope\n```zero-scope\n{"version":1,"allow":["' + allow +
        '"],"exclude":[]}\n```\n'
    )
    return freeze_pentest_md(engagement, tmp_path / "snapshot")


def _path_frozen(tmp_path, *, origin: str, prefix: str):
    engagement = tmp_path / "engagement"
    engagement.mkdir()
    manifest = {"version": 2, "allow": [{"origin": origin, "path_prefix": prefix}],
                "exclude": []}
    (engagement / "pentest.md").write_text(
        "# Scope\n```zero-scope\n" + json.dumps(manifest) + "\n```\n"
    )
    return freeze_pentest_md(engagement, tmp_path / "snapshot")


def test_gateway_uses_canonical_scope_origin_and_rejects_snapshot_edit(tmp_path):
    frozen = _frozen(tmp_path)
    route = {Origin("http", "allowed.test", 8080): GatewayEndpoint("127.0.0.1", 8080)}
    gateway = ScopeGateway(frozen, route)
    try:
        assert gateway.http_route("http://ALLOWED.TEST:8080/path") == route[
            Origin("http", "allowed.test", 8080)
        ]
        assert gateway.http_route("http://allowed.test:9090/path") is None
        assert gateway.http_route("http://127.0.0.1:8080/path") is None
    finally:
        gateway.close()
    frozen.snapshot_path.chmod(0o600)
    frozen.snapshot_path.write_text("changed")
    with pytest.raises(ScopeError, match="snapshot"):
        ScopeGateway(frozen, route)


def test_path_scoped_http_gateway_forwards_only_instance_and_rechecks_redirect(tmp_path):
    requests: list[tuple[str, str]] = []

    class Target(BaseHTTPRequestHandler):
        def do_GET(self):
            requests.append((self.path, self.headers["Host"]))
            if self.path == "/id/redirect":
                self.send_response(302)
                self.send_header("Location", "http://allowed.test:8080/other-id/page")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, *_args):
            pass

    target = ThreadingHTTPServer(("127.0.0.1", 0), Target)
    thread = threading.Thread(target=target.serve_forever, daemon=True)
    thread.start()
    frozen = _path_frozen(tmp_path, origin="http://allowed.test:8080", prefix="/id/")
    gateway = ScopeGateway(
        frozen, {Origin("http", "allowed.test", 8080):
                 GatewayEndpoint("127.0.0.1", target.server_port)},
    ).start()
    try:
        def request(url, *, headers=None):
            client = http.client.HTTPConnection("127.0.0.1", gateway.port, timeout=3)
            try:
                client.request("GET", url, headers=headers or {})
                response = client.getresponse()
                return response.status, response.getheader("Location"), response.read()
            finally:
                client.close()

        status, location, _body = request(
            "http://allowed.test:8080/id/redirect",
            headers={"Host": "other.test:8080"},
        )
        assert status == 302
        assert location == "http://allowed.test:8080/other-id/page"
        status, _location, _body = request(location)
        assert status == 403
        status, _location, _body = request(
            "http://allowed.test:8080/id/%2e%2e/other-id/page"
        )
        assert status == 403
        status, _location, body = request("http://ALLOWED.TEST.:8080/id/page")
        assert status == 200
        assert body == b"ok"
        assert requests == [
            ("/id/redirect", "allowed.test:8080"),
            ("/id/page", "allowed.test:8080"),
        ]
    finally:
        gateway.close()
        target.shutdown()
        target.server_close()
        thread.join(timeout=5)


@pytest.mark.parametrize("path_prefix", [None, "/id/"])
def test_https_target_gateway_inspects_instead_of_returning_opaque_tunnel(tmp_path, path_prefix):
    frozen = (_path_frozen(tmp_path, origin="https://allowed.test:443", prefix=path_prefix)
              if path_prefix else _frozen(tmp_path, allow="https://allowed.test:443"))
    origin = Origin("https", "allowed.test", 443)
    gateway = ScopeGateway(frozen, {origin: GatewayEndpoint("127.0.0.1", 8443)})
    try:
        assert gateway.target_tls is not None
        assert gateway.target_tls_origin("allowed.test:443") == origin
        assert gateway.connect_route("allowed.test:443") is None
        assert gateway.https_route("https://allowed.test:443/id/page") is not None
        if path_prefix:
            assert gateway.https_route("https://allowed.test:443/other/page") is None
    finally:
        gateway.close()


def test_http_target_gateway_denies_opaque_connect_before_dial(tmp_path):
    frozen = _frozen(tmp_path)
    origin = Origin("http", "allowed.test", 8080)
    gateway = ScopeGateway(frozen, {origin: GatewayEndpoint("127.0.0.1", 8443)}).start()
    try:
        assert gateway.connect_route("allowed.test:443") is None
        client = http.client.HTTPConnection("127.0.0.1", gateway.port, timeout=3)
        try:
            client.request("CONNECT", "allowed.test:443")
            response = client.getresponse()
            assert response.status == 403
            response.read()
        finally:
            client.close()
    finally:
        gateway.close()


def test_provider_route_cannot_override_a_scoped_target(tmp_path):
    frozen = _frozen(tmp_path, allow="https://provider.test:443")
    origin = Origin("https", "provider.test", 443)
    with pytest.raises(ScopeError, match="override"):
        ScopeGateway(
            frozen, {origin: GatewayEndpoint("127.0.0.1", 443)},
            {origin: GatewayEndpoint("127.0.0.1", 8443)},
        )
    with pytest.raises(ScopeError, match="pinned IP"):
        ScopeGateway(frozen, {origin: GatewayEndpoint("provider.test", 443)})


def test_container_relay_releases_socket_after_both_directions_close():
    relay = _Relay(18080)
    client, peer = socket.socketpair()
    try:
        relay.clients[7] = client
        relay._mark_closed(7, from_host=False)
        assert 7 in relay.clients
        relay._mark_closed(7, from_host=True)
        assert relay.clients == {}
        peer.settimeout(1)
        assert peer.recv(1) == b""
    finally:
        client.close()
        peer.close()


@pytest.mark.parametrize("change", [
    {"NetworkMode": "bridge"},
    {"ReadonlyRootfs": False},
    {"CapDrop": []},
    {"Privileged": True},
    {"SecurityOpt": []},
])
def test_host_relay_refuses_actor_without_networkless_boundary(monkeypatch, change):
    config = {"NetworkMode": "none", "ReadonlyRootfs": True,
              "CapDrop": ["ALL"], "Privileged": False,
              "SecurityOpt": ["no-new-privileges:true"]}
    config.update(change)
    monkeypatch.setattr(subprocess, "run", lambda *_args, **_kwargs:
                        subprocess.CompletedProcess([], 0, json.dumps([{"HostConfig": config}]), ""))
    relay = DockerExecEgressRelay("synthetic-container", None)
    with pytest.raises(RelayError, match="networkless"):
        relay._verify_container_boundary()


def test_coalesced_connect_payload_survives_and_gateway_close_ends_tunnel(tmp_path):
    frozen = _frozen(tmp_path)
    route = {Origin("http", "allowed.test", 8080): GatewayEndpoint("127.0.0.1", 8080)}
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen()
    received: list[bytes] = []
    ended = threading.Event()

    def provider() -> None:
        connection, _address = listener.accept()
        with connection:
            received.append(connection.recv(4))
            connection.sendall(b"PONG")
            connection.settimeout(3)
            assert connection.recv(1) == b""
            ended.set()

    thread = threading.Thread(target=provider, daemon=True)
    thread.start()
    gateway = ScopeGateway(
        frozen, route,
        {Origin("https", "provider.test", 443):
         GatewayEndpoint("127.0.0.1", listener.getsockname()[1])},
    ).start()
    try:
        client = socket.create_connection(("127.0.0.1", gateway.port), timeout=3)
        with client:
            client.settimeout(3)
            client.sendall(b"CONNECT provider.test:443 HTTP/1.1\r\n"
                           b"Host: provider.test:443\r\n\r\nPING")
            data = bytearray()
            while b"PONG" not in data:
                data.extend(client.recv(4096))
            assert b"200 Connection Established" in data
            assert received == [b"PING"]
            gateway.close()
            assert client.recv(1) == b""
        assert ended.wait(2)
    finally:
        gateway.close()
        listener.close()
        thread.join(timeout=5)


def test_close_rejects_connect_registered_after_shutdown(tmp_path):
    frozen = _frozen(tmp_path)
    route = {Origin("http", "allowed.test", 8080): GatewayEndpoint("127.0.0.1", 8080)}
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen()
    registration_waiting = threading.Event()
    release_registration = threading.Event()
    provider_done = threading.Event()
    received: list[bytes] = []

    class PausedGateway(ScopeGateway):
        def register_tunnel(self, client, upstream):
            registration_waiting.set()
            assert release_registration.wait(3)
            return super().register_tunnel(client, upstream)

    def provider() -> None:
        connection, _address = listener.accept()
        with connection:
            connection.settimeout(3)
            received.append(connection.recv(4))
            provider_done.set()

    thread = threading.Thread(target=provider, daemon=True)
    thread.start()
    gateway = PausedGateway(
        frozen, route,
        {Origin("https", "provider.test", 443):
         GatewayEndpoint("127.0.0.1", listener.getsockname()[1])},
    ).start()
    client = socket.create_connection(("127.0.0.1", gateway.port), timeout=3)
    try:
        client.settimeout(3)
        client.sendall(b"CONNECT provider.test:443 HTTP/1.1\r\n"
                       b"Host: provider.test:443\r\n\r\nPING")
        assert registration_waiting.wait(3)
        gateway.close()
        release_registration.set()
        assert client.recv(4096) == b""
        assert provider_done.wait(3)
        assert received == [b""]
        assert gateway._tunnels == set()
    finally:
        release_registration.set()
        client.close()
        gateway.close()
        listener.close()
        thread.join(timeout=5)
