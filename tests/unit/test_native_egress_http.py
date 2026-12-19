"""Bounded authenticated HTTP forwarding through the frozen target gateway."""
from __future__ import annotations

import http.client
import socket
import threading
from contextlib import ExitStack
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

import zero.container.native_egress as native_egress
from zero.container.native_egress import MAX_REQUEST_BODY, GatewayEndpoint, ScopeGateway
from zero.orchestrator.frozen_scope import Origin, freeze_pentest_md


ALLOWED = "http://app.test:8080"
EXCLUDED = "http://app.test:9090"


class _Target(BaseHTTPRequestHandler):
    def _handle(self) -> None:
        size = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(size)
        self.server.visits.append((self.command, self.path, dict(self.headers), body))
        if self.path == "/hold":
            self.server.hold_started.set()
            if self.server.hold_release.wait(3):
                self.connection.settimeout(2)
                if self.connection.recv(1) == b"":
                    self.server.hold_peer_closed.set()
            return
        if self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", EXCLUDED + "/blocked")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        response = b"target ok"
        self.send_response(200)
        self.send_header("Content-Length", str(len(response)))
        self.send_header("Set-Cookie", "renewed=yes; Path=/")
        self.send_header("Connection", "X-Response-Hop")
        self.send_header("X-Response-Hop", "upstream-secret")
        self.send_header("Proxy-Connection", "X-Proxy-Response")
        self.send_header("X-Proxy-Response", "proxy-secret")
        self.send_header("Proxy-Authenticate", "Basic synthetic")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(response)

    do_GET = do_HEAD = do_POST = do_PUT = do_PATCH = do_DELETE = do_OPTIONS = _handle

    def log_message(self, *_args: object) -> None:
        pass


class _Server(ThreadingHTTPServer):
    def __init__(self) -> None:
        super().__init__(("127.0.0.1", 0), _Target)
        self.visits: list[tuple[str, str, dict[str, str], bytes]] = []
        self.hold_started = threading.Event()
        self.hold_release = threading.Event()
        self.hold_peer_closed = threading.Event()

    def __enter__(self):
        self.thread = threading.Thread(target=self.serve_forever, daemon=True)
        self.thread.start()
        return self

    def __exit__(self, *_args):
        self.shutdown()
        self.server_close()
        self.thread.join(timeout=5)


@pytest.fixture
def proxy(tmp_path):
    engagement = tmp_path / "engagement"
    engagement.mkdir()
    (engagement / "pentest.md").write_text(
        "# Scope\n```zero-scope\n"
        '{"version":1,"allow":["http://app.test:8080"],'
        '"exclude":["http://app.test:9090"]}\n```\n'
    )
    frozen = freeze_pentest_md(engagement, tmp_path / "snapshot")
    with ExitStack() as stack:
        allowed = stack.enter_context(_Server())
        excluded = stack.enter_context(_Server())
        gateway = stack.enter_context(ScopeGateway(
            frozen,
            {Origin("http", "app.test", 8080):
             GatewayEndpoint("127.0.0.1", allowed.server_port)},
        ))
        yield gateway, allowed, excluded


def _request(gateway: ScopeGateway, method: str, url: str, *, body: bytes | None = None,
             headers: dict[str, str] | None = None) -> tuple[int, dict[str, str], bytes]:
    connection = http.client.HTTPConnection("127.0.0.1", gateway.port, timeout=3)
    try:
        connection.request(method, url, body=body, headers=headers or {})
        response = connection.getresponse()
        return response.status, dict(response.getheaders()), response.read()
    finally:
        connection.close()


def test_authenticated_post_forwards_body_and_end_to_end_headers(proxy):
    gateway, allowed, excluded = proxy
    status, headers, body = _request(
        gateway, "POST", ALLOWED + "/submit", body=b'{"item":1}',
        headers={
            "Host": "evil.test:9090", "Content-Type": "application/json",
            "Cookie": "session=synthetic", "Authorization": "Bearer synthetic",
            "Proxy-Authorization": "Basic synthetic", "Connection": "X-Remove",
            "X-Remove": "hop-secret", "Proxy-Connection": "X-Proxy-Only",
            "X-Proxy-Only": "proxy-secret",
        },
    )
    assert status == 200 and body == b"target ok"
    assert headers["Set-Cookie"] == "renewed=yes; Path=/"
    assert "Connection" not in headers and "X-Response-Hop" not in headers
    assert "Proxy-Connection" not in headers and "X-Proxy-Response" not in headers
    assert "Proxy-Authenticate" not in headers
    method, path, forwarded, payload = allowed.visits[0]
    assert (method, path, payload) == ("POST", "/submit", b'{"item":1}')
    forwarded = {name.lower(): value for name, value in forwarded.items()}
    assert forwarded["host"] == "app.test:8080"
    assert forwarded["cookie"] == "session=synthetic"
    assert forwarded["authorization"] == "Bearer synthetic"
    assert forwarded["content-type"] == "application/json"
    assert "proxy-authorization" not in forwarded and "x-remove" not in forwarded
    assert "proxy-connection" not in forwarded and "x-proxy-only" not in forwarded
    assert excluded.visits == []


def test_origin_only_route_forwards_canonical_host(proxy):
    gateway, allowed, excluded = proxy
    status, _headers, body = _request(
        gateway, "GET", "http://APP.TEST.:8080/vhost",
        headers={"Host": "evil.test:9090"},
    )
    assert status == 200 and body == b"target ok"
    forwarded = {name.lower(): value for name, value in allowed.visits[-1][2].items()}
    assert forwarded["host"] == "app.test:8080"
    assert excluded.visits == []


@pytest.mark.parametrize("method,body", [
    ("HEAD", None), ("PUT", b"put-body"), ("PATCH", b"patch-body"),
    ("DELETE", None), ("OPTIONS", None),
])
def test_common_methods_still_route_by_exact_origin(proxy, method, body):
    gateway, allowed, excluded = proxy
    status, _headers, response_body = _request(
        gateway, method, ALLOWED + "/method", body=body,
    )
    assert status == 200
    assert response_body == (b"" if method == "HEAD" else b"target ok")
    assert allowed.visits[-1][0] == method
    assert allowed.visits[-1][3] == (body or b"")
    denied, _headers, _body = _request(gateway, method, EXCLUDED + "/method", body=body)
    assert denied == 403
    assert excluded.visits == []


def test_post_redirect_and_direct_exclusion_never_hit_excluded_fixture(proxy):
    gateway, allowed, excluded = proxy
    status, headers, _body = _request(
        gateway, "POST", ALLOWED + "/redirect", body=b"synthetic",
        headers={"Cookie": "session=synthetic"},
    )
    assert status == 302 and headers["Location"] == EXCLUDED + "/blocked"
    status, _headers, _body = _request(gateway, "GET", headers["Location"])
    assert status == 403
    status, _headers, _body = _request(gateway, "POST", EXCLUDED + "/direct", body=b"x")
    assert status == 403
    assert len(allowed.visits) == 1
    assert excluded.visits == []


def test_oversize_or_ambiguous_body_is_rejected_before_target_contact(proxy):
    gateway, allowed, excluded = proxy
    status, _headers, _body = _request(
        gateway, "POST", ALLOWED + "/oversized", body=b"",
        headers={"Content-Length": str(MAX_REQUEST_BODY + 1)},
    )
    assert status == 413
    status, _headers, _body = _request(
        gateway, "POST", ALLOWED + "/chunked", body=b"",
        headers={"Transfer-Encoding": "chunked"},
    )
    assert status == 501
    assert allowed.visits == [] and excluded.visits == []


def test_partial_body_has_absolute_deadline_and_never_reaches_target(proxy, monkeypatch):
    gateway, allowed, excluded = proxy
    monkeypatch.setattr(native_egress, "REQUEST_READ_TIMEOUT", 0.15)
    with socket.create_connection(("127.0.0.1", gateway.port), timeout=2) as client:
        client.settimeout(2)
        client.sendall(
            f"POST {ALLOWED}/partial HTTP/1.1\r\n"
            "Host: app.test:8080\r\nContent-Length: 8\r\n\r\n".encode() + b"half"
        )
        assert client.recv(4096).startswith(b"HTTP/1.1 408 ")
    assert allowed.visits == [] and excluded.visits == []


def test_segmented_body_is_forwarded_when_completed_before_deadline(proxy):
    gateway, allowed, excluded = proxy
    with socket.create_connection(("127.0.0.1", gateway.port), timeout=2) as client:
        client.settimeout(2)
        client.sendall(
            f"POST {ALLOWED}/segmented HTTP/1.1\r\n"
            "Host: app.test:8080\r\nContent-Length: 8\r\n\r\n".encode() + b"half"
        )
        client.sendall(b"done")
        assert b"200 OK" in client.recv(4096)
    assert allowed.visits[0][3] == b"halfdone"
    assert excluded.visits == []


def test_oversize_response_is_refused(proxy, monkeypatch):
    gateway, allowed, excluded = proxy
    monkeypatch.setattr(native_egress, "MAX_RESPONSE_BODY", 4)
    status, _headers, _body = _request(gateway, "GET", ALLOWED + "/too-large")
    assert status == 502
    assert allowed.visits[0][1] == "/too-large"
    assert excluded.visits == []


@pytest.mark.parametrize("method,body", [("GET", None), ("POST", b"synthetic")])
def test_close_rejects_http_request_paused_after_dial(proxy, monkeypatch, method, body):
    gateway, allowed, excluded = proxy
    entered = threading.Event()
    release = threading.Event()
    original = gateway.send_http_request

    def paused(*args, **kwargs):
        entered.set()
        assert release.wait(3)
        return original(*args, **kwargs)

    monkeypatch.setattr(gateway, "send_http_request", paused)
    outcome: list[object] = []

    def request() -> None:
        try:
            outcome.append(_request(gateway, method, ALLOWED + "/late", body=body))
        except Exception as exc:
            outcome.append(exc)

    thread = threading.Thread(target=request, daemon=True)
    thread.start()
    try:
        assert entered.wait(3)
        gateway.close()
    finally:
        release.set()
        thread.join(timeout=3)
    assert not thread.is_alive()
    assert len(outcome) == 1 and isinstance(outcome[0], Exception)
    assert allowed.visits == [] and excluded.visits == []
    assert gateway._tunnels == set()


def test_close_terminates_active_http_response_sockets(proxy):
    gateway, allowed, excluded = proxy
    outcome: list[object] = []

    def request() -> None:
        try:
            outcome.append(_request(gateway, "GET", ALLOWED + "/hold"))
        except Exception as exc:
            outcome.append(exc)

    thread = threading.Thread(target=request, daemon=True)
    thread.start()
    try:
        assert allowed.hold_started.wait(3)
        assert len(gateway._tunnels) == 2
        gateway.close()
        assert gateway._tunnels == set()
        assert len(allowed.visits) == 1
        assert excluded.visits == []
    finally:
        allowed.hold_release.set()
        thread.join(timeout=3)
    assert not thread.is_alive()
    assert len(outcome) == 1 and isinstance(outcome[0], Exception)
    assert allowed.hold_peer_closed.wait(2)
