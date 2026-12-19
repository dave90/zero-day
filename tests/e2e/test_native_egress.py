"""Synthetic target egress proof for a networkless native Kali actor.

The container has ``--network none``. A root-owned localhost relay passes bytes
over a dedicated Docker exec stdio channel to a host-owned gateway; the actor runs as UID 10001. The
gateway is intentionally a small fixture proxy, not a production HTTP parser.
Only localhost fixture servers receive traffic, and no model is started.
"""
from __future__ import annotations

import base64
import http.client
import json
import os
import shutil
import socket
import socketserver
import subprocess
import threading
import uuid
from contextlib import ExitStack, asynccontextmanager, contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

import pytest
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from zero.orchestrator.frozen_scope import ScopeError, TargetDecision, parse_scope


IMAGE = os.environ.get("ZERO_NATIVE_IMAGE", "zero-sandbox:latest")
PROXY_PORT = 18080
ALLOWED = "http://host.docker.internal:8080"
EXCLUDED = "http://host.docker.internal:9090"
_SCOPE = parse_scope(
    '```zero-scope\n{"version":1,"allow":["http://host.docker.internal:8080"],'
    '"exclude":["http://host.docker.internal:9090"]}\n```\n'
)
_RELAY = """
import base64, json, socket, sys, threading

clients = {}
clients_lock = threading.Lock()
output_lock = threading.Lock()
def emit(kind, key, data=None):
    frame = {'type':kind, 'id':key}
    if data is not None: frame['data'] = base64.b64encode(data).decode()
    with output_lock:
        sys.stdout.write(json.dumps(frame, separators=(',',':'))+'\\n')
        sys.stdout.flush()

def read_client(key, client):
    try:
        while data := client.recv(65536): emit('data', key, data)
    except OSError:
        pass
    finally:
        emit('close', key)

def read_host():
    for line in sys.stdin:
        frame = json.loads(line)
        with clients_lock: client = clients.get(frame['id'])
        if client is None: continue
        try:
            if frame['type'] == 'data': client.sendall(base64.b64decode(frame['data']))
            elif frame['type'] == 'close': client.shutdown(socket.SHUT_WR)
        except OSError:
            pass

listener = socket.socket()
listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
listener.bind(('127.0.0.1', 18080))
listener.listen()
emit('ready', 0)
threading.Thread(target=read_host, daemon=True).start()
key = 0
while True:
    client, _ = listener.accept()
    key += 1
    with clients_lock: clients[key] = client
    emit('open', key)
    threading.Thread(target=read_client, args=(key,client), daemon=True).start()
"""


def _image_exists() -> bool:
    return (shutil.which("docker") is not None and subprocess.run(
        ["docker", "image", "inspect", IMAGE], capture_output=True,
    ).returncode == 0)


pytestmark = [
    pytest.mark.docker,
    pytest.mark.skipif(not _image_exists(), reason=(
        f"{IMAGE} image not built — docker build -t {IMAGE} -f docker/Dockerfile ."
    )),
]


class _FixtureHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        self.server.requests.append(self.path)
        if self.server.server_port == 8080 and self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", EXCLUDED + "/from-redirect")
            self.end_headers()
            return
        if self.server.server_port == 8080 and self.path == "/page":
            body = (
                "<!doctype html><title>Allowed fixture</title><h1>Allowed page</h1>"
                f"<iframe src='{EXCLUDED}/from-iframe'></iframe>"
                f"<script>new Image().src='{EXCLUDED}/from-js';</script>"
            ).encode()
        else:
            body = b"allowed fixture" if self.server.server_port == 8080 else b"excluded fixture"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args: object) -> None:
        pass


class _FixtureServer(ThreadingHTTPServer):
    requests: list[str]

    def __init__(self, port: int) -> None:
        super().__init__(("127.0.0.1", port), _FixtureHandler)
        self.requests = []


class _ProviderHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        self.server.requests.append(self.request.recv(4))
        self.request.sendall(b"PONG")


class _ProviderServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    requests: list[bytes]

    def __init__(self) -> None:
        super().__init__(("127.0.0.1", 0), _ProviderHandler)
        self.requests = []


class _GatewayHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self) -> None:
        try:
            decision = self.server.policy.classify_target(self.path)
            parts = urlsplit(self.path)
            if decision != TargetDecision.ALLOWED or parts.scheme != "http":
                raise ScopeError("unscoped origin")
        except (ScopeError, ValueError):
            self._deny()
            return
        self.server.allowed_requests.append(self.path)
        path = parts.path or "/"
        if parts.query:
            path += "?" + parts.query
        upstream = http.client.HTTPConnection("127.0.0.1", 8080, timeout=3)
        try:
            # Ignore the caller's Host and Proxy-Authorization headers. The
            # policy-selected origin fixes the actual dial and HTTP authority.
            upstream.request("GET", path, headers={"Host": "host.docker.internal:8080"})
            result = upstream.getresponse()
            body = result.read()
            self.send_response(result.status)
            for key, value in result.getheaders():
                if key.lower() in {"content-type", "location"}:
                    self.send_header(key, value)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        finally:
            upstream.close()

    def do_CONNECT(self) -> None:
        if self.path != "provider.test:443":
            self._deny()
            return
        self.server.provider_connects.append(self.path)
        upstream = socket.create_connection(("127.0.0.1", self.server.provider_port), timeout=3)
        try:
            self.send_response(200, "Connection Established")
            self.end_headers()
            self.wfile.flush()
            self.connection.settimeout(3)
            data = self.connection.recv(4)
            upstream.sendall(data)
            self.connection.sendall(upstream.recv(4))
        finally:
            upstream.close()
            self.close_connection = True

    def _deny(self) -> None:
        self.server.denied_requests.append((self.command, self.path))
        body = b"egress denied"
        self.send_response(403)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args: object) -> None:
        pass


class _GatewayServer(ThreadingHTTPServer):
    def __init__(self, provider_port: int) -> None:
        super().__init__(("127.0.0.1", 0), _GatewayHandler)
        self.policy = _SCOPE
        self.provider_port = provider_port
        self.allowed_requests: list[str] = []
        self.denied_requests: list[tuple[str, str]] = []
        self.provider_connects: list[str] = []


@contextmanager
def _serving(server):
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def _docker(*args: str, timeout: int = 30) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(["docker", *args], capture_output=True, text=True, timeout=timeout)
    assert result.returncode == 0, result.stderr[-1000:]
    return result


class _RelaySession:
    """Host end of a dedicated Docker exec stdio channel for proxy bytes only."""

    def __init__(self, name: str, gateway_port: int) -> None:
        self.gateway_port = gateway_port
        self.process = subprocess.Popen(
            ["docker", "exec", "-i", "--user", "0:0", name,
             "python3", "-u", "-c", _RELAY],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        self.sockets: dict[int, socket.socket] = {}
        self.output_lock = threading.Lock()
        self.ready = threading.Event()
        self.failure: Exception | None = None
        self.reader = threading.Thread(target=self._read_frames, daemon=True)
        self.reader.start()
        if not self.ready.wait(10) or self.failure is not None:
            self.close()
            raise RuntimeError(f"Docker stdio relay did not start: {self.failure}")

    def _send(self, kind: str, key: int, data: bytes | None = None) -> None:
        frame: dict[str, object] = {"type": kind, "id": key}
        if data is not None:
            frame["data"] = base64.b64encode(data).decode("ascii")
        with self.output_lock:
            assert self.process.stdin is not None
            self.process.stdin.write(json.dumps(frame, separators=(",", ":")).encode() + b"\n")
            self.process.stdin.flush()

    def _pump_gateway(self, key: int, connection: socket.socket) -> None:
        try:
            while data := connection.recv(65536):
                self._send("data", key, data)
        except (BrokenPipeError, OSError):
            pass
        finally:
            try:
                self._send("close", key)
            except (BrokenPipeError, OSError):
                pass

    def _read_frames(self) -> None:
        try:
            assert self.process.stdout is not None
            for raw in self.process.stdout:
                frame = json.loads(raw)
                kind, key = frame["type"], frame["id"]
                if kind == "ready":
                    self.ready.set()
                elif kind == "open":
                    connection = socket.create_connection(("127.0.0.1", self.gateway_port), 3)
                    self.sockets[key] = connection
                    threading.Thread(
                        target=self._pump_gateway, args=(key, connection), daemon=True,
                    ).start()
                elif kind == "data":
                    self.sockets[key].sendall(base64.b64decode(frame["data"]))
                elif kind == "close":
                    self.sockets[key].shutdown(socket.SHUT_WR)
        except Exception as exc:
            self.failure = exc
            self.ready.set()

    def close(self) -> None:
        self.process.terminate()
        try:
            self.process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait(timeout=5)
        for connection in self.sockets.values():
            connection.close()
        self.reader.join(timeout=5)


@pytest.fixture(scope="module")
def egress_fixture():
    with ExitStack() as stack:
        allowed = stack.enter_context(_serving(_FixtureServer(8080)))
        excluded = stack.enter_context(_serving(_FixtureServer(9090)))
        provider = stack.enter_context(_serving(_ProviderServer()))
        gateway = stack.enter_context(_serving(_GatewayServer(provider.server_address[1])))
        name = f"zero-egress-{uuid.uuid4().hex[:8]}"
        _docker(
            "run", "-d", "--rm", "--init", "--name", name,
            "--network", "none", "--read-only", "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges", "--shm-size", "1g",
            "--tmpfs", "/tmp:rw,uid=10001,gid=10001,size=1g",
            "--tmpfs", "/home/zero-browser:rw,uid=10001,gid=10001,size=256m",
            "--entrypoint", "sh", IMAGE, "-c", "sleep 300",
        )
        try:
            relay = _RelaySession(name, gateway.server_port)
            try:
                result = _docker(
                    "exec", "--user", "10001:10001", name,
                    "curl", "-fsS", "--max-time", "3", "--proxy",
                    f"http://127.0.0.1:{PROXY_PORT}", ALLOWED + "/ready",
                )
                assert "allowed fixture" in result.stdout
                yield name, allowed, excluded, provider, gateway
            finally:
                relay.close()
        finally:
            _docker("rm", "-f", name)


def _actor_exec(name: str, *args: str) -> subprocess.CompletedProcess[str]:
    return _docker("exec", "--user", "10001:10001", name, *args)


def test_networkless_shell_reaches_only_scoped_fixture(egress_fixture):
    name, allowed, excluded, provider, gateway = egress_fixture
    proxy = f"http://127.0.0.1:{PROXY_PORT}"
    assert "allowed fixture" in _actor_exec(
        name, "curl", "-fsS", "--proxy", proxy, ALLOWED + "/ok",
    ).stdout
    blocked = _actor_exec(
        name, "python3", "-c", "import subprocess,sys; "
        "sys.exit(0 if subprocess.run(['curl','-s','-o','/dev/null','-w','%{http_code}',"
        "'--proxy',sys.argv[1],sys.argv[2]],capture_output=True,text=True).stdout == '403' "
        "else 1)",
        proxy, EXCLUDED + "/python-subprocess",
    )
    assert blocked.returncode == 0
    redirect = _actor_exec(
        name, "curl", "-sS", "-L", "--proxy", proxy,
        "-o", "/dev/null", "-w", "%{http_code}", ALLOWED + "/redirect",
    )
    assert redirect.stdout == "403"
    assert "/redirect" in allowed.requests
    assert excluded.requests == []
    assert ("GET", EXCLUDED + "/python-subprocess") in gateway.denied_requests
    assert ("GET", EXCLUDED + "/from-redirect") in gateway.denied_requests
    assert provider.requests == []


def test_direct_dns_ipv4_ipv6_and_connect_bypass_are_blocked(egress_fixture):
    name, _allowed, excluded, provider, gateway = egress_fixture
    inspect = json.loads(_docker("inspect", name).stdout)[0]
    assert inspect["HostConfig"]["NetworkMode"] == "none"
    assert inspect["HostConfig"]["ReadonlyRootfs"] is True
    assert inspect["HostConfig"]["CapDrop"] == ["ALL"]
    assert _actor_exec(name, "id", "-u").stdout.strip() == "10001"
    script = """
import json, socket, sys
targets = [('127.0.0.1',9090), ('::1',9090), ('1.1.1.1',80),
           ('2001:db8::1',9090), ('host.docker.internal',9090)]
results = {}
for host, port in targets:
    try:
        connection = socket.create_connection((host,port),timeout=0.5)
        connection.close()
        results[host] = 'connected'
    except OSError:
        results[host] = 'blocked'
print(json.dumps(results))
"""
    result = _actor_exec(name, "python3", "-c", script)
    assert set(json.loads(result.stdout).values()) == {"blocked"}
    bypass = _actor_exec(name, "python3", "-c", """
import subprocess
result = subprocess.run(['curl','--noproxy','*','--max-time','2',
                         'http://host.docker.internal:9090/direct-subprocess'],
                        capture_output=True)
assert result.returncode != 0
""")
    assert bypass.returncode == 0
    # An actor can send raw proxy bytes, so the gateway must also reject
    # alternate DNS names, IPv4/IPv6 literals, and CONNECT tunnels.
    aliases = [
        "http://127.0.0.1:9090/ip4", "http://[::1]:9090/ip6",
        "http://localhost:9090/dns", "http://example.test:9090/dns",
    ]
    alias_probe = _actor_exec(name, "python3", "-c", """
import socket,sys
for url in sys.argv[1:]:
    s=socket.create_connection(('127.0.0.1',18080),timeout=2)
    s.sendall(f'GET {url} HTTP/1.1\\r\\nHost: ignored\\r\\n\\r\\n'.encode())
    assert b'403' in s.recv(4096)
    s.close()
""", *aliases)
    assert alias_probe.returncode == 0
    # CONNECT is not a way to tunnel to an excluded origin or an IP literal.
    connect = _actor_exec(name, "python3", "-c", """
import socket,sys
for authority in ('host.docker.internal:9090','127.0.0.1:9090','[::1]:9090'):
    s=socket.create_connection(('127.0.0.1',18080),timeout=2)
    s.sendall(f'CONNECT {authority} HTTP/1.1\\r\\nHost: {authority}\\r\\n\\r\\n'.encode())
    assert b'403' in s.recv(4096)
    s.close()
""")
    assert connect.returncode == 0
    assert excluded.requests == []
    assert provider.requests == []
    assert {target for method, target in gateway.denied_requests if method == "GET"} >= set(aliases)
    assert {target for method, target in gateway.denied_requests if method == "CONNECT"} >= {
        "host.docker.internal:9090", "127.0.0.1:9090", "[::1]:9090",
    }


def test_synthetic_provider_connect_uses_only_gateway(egress_fixture):
    name, _allowed, excluded, provider, gateway = egress_fixture
    result = _actor_exec(name, "python3", "-c", """
import socket
s=socket.create_connection(('127.0.0.1',18080),timeout=2)
s.sendall(b'CONNECT provider.test:443 HTTP/1.1\\r\\nHost: provider.test:443\\r\\n\\r\\n')
assert b'200 Connection Established' in s.recv(4096)
s.sendall(b'PING')
assert s.recv(4) == b'PONG'
s.close()
""")
    assert result.returncode == 0
    assert provider.requests == [b"PING"]
    assert gateway.provider_connects == ["provider.test:443"]
    assert excluded.requests == []


@asynccontextmanager
async def _browser(name: str):
    params = StdioServerParameters(command="docker", args=[
        "exec", "-i", "--user", "10001:10001", name,
        "/opt/zero-browser/node_modules/.bin/playwright-mcp",
        "--browser", "chromium", "--headless", "--sandbox", "--isolated",
        "--ignore-roots", "--no-webmcp",
        "--proxy-server", f"http://127.0.0.1:{PROXY_PORT}",
    ])
    async with stdio_client(params) as streams:
        async with ClientSession(*streams) as session:
            await session.initialize()
            yield session


async def test_chromium_redirect_javascript_and_iframe_cannot_reach_exclusion(egress_fixture):
    name, allowed, excluded, _provider, gateway = egress_fixture
    async with _browser(name) as browser:
        page = await browser.call_tool("browser_navigate", {"url": ALLOWED + "/page"})
        assert not page.isError
        await browser.call_tool("browser_evaluate", {
            "function": "() => new Promise(resolve => setTimeout(resolve, 800))",
        })
        direct = await browser.call_tool("browser_navigate", {"url": EXCLUDED + "/browser"})
        assert not direct.isError
        text = await browser.call_tool("browser_evaluate", {
            "function": "() => document.body.innerText",
        })
        assert "egress denied" in "\n".join(getattr(c, "text", "") for c in text.content)
        await browser.call_tool("browser_navigate", {"url": ALLOWED + "/redirect"})
    assert "/page" in allowed.requests and "/redirect" in allowed.requests
    denied_urls = {target for _method, target in gateway.denied_requests}
    assert {EXCLUDED + "/from-js", EXCLUDED + "/from-iframe",
            EXCLUDED + "/browser", EXCLUDED + "/from-redirect"} <= denied_urls
    assert excluded.requests == []
