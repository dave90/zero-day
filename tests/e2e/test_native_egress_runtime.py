"""Exercise the baked candidate gateway and relay against local fixtures."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import threading
import time
import uuid
from contextlib import ExitStack
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from zero.container.native_egress import DockerExecEgressRelay, GatewayEndpoint, ScopeGateway
from zero.orchestrator.frozen_scope import Origin, freeze_pentest_md


IMAGE = os.environ.get("ZERO_NATIVE_IMAGE", "zero-sandbox:latest")
ALLOWED = "http://host.docker.internal:8080"
EXCLUDED = "http://host.docker.internal:9090"
BRIEF = (
    "# Synthetic scope\n```zero-scope\n"
    '{"version":1,"allow":["http://host.docker.internal:8080"],'
    '"exclude":["http://host.docker.internal:9090"]}\n```\n'
)


def _image_exists() -> bool:
    return (shutil.which("docker") is not None and subprocess.run(
        ["docker", "image", "inspect", IMAGE], capture_output=True,
    ).returncode == 0)


pytestmark = [pytest.mark.docker, pytest.mark.skipif(
    not _image_exists(),
    reason=f"{IMAGE} image not built — docker build -t {IMAGE} -f docker/Dockerfile .",
)]


class _Fixture(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        self.server.visits.append(self.path)
        if self.server.server_port == 8080 and self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", EXCLUDED + "/redirected")
            self.end_headers()
            return
        if self.server.server_port == 8080 and self.path == "/instance/redirect":
            self.send_response(302)
            self.send_header("Location", ALLOWED + "/other-instance/redirected")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if self.server.server_port == 8080 and self.path == "/instance/page":
            body = (
                "<h1>instance page</h1>"
                f"<iframe src='{ALLOWED}/other-instance/iframe'></iframe>"
                f"<script>new Image().src='{ALLOWED}/other-instance/javascript';</script>"
            ).encode()
        elif self.server.server_port == 8080 and self.path == "/page":
            body = (
                "<h1>allowed page</h1>"
                f"<iframe src='{EXCLUDED}/iframe'></iframe>"
                f"<script>new Image().src='{EXCLUDED}/javascript';</script>"
            ).encode()
        else:
            body = b"allowed" if self.server.server_port == 8080 else b"excluded"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self) -> None:
        body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        self.server.visits.append(self.path)
        self.server.posts.append((self.path, dict(self.headers), body))
        if self.server.server_port == 8080 and self.path == "/post-redirect":
            self.send_response(302)
            self.send_header("Location", EXCLUDED + "/post-redirected")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        response = b"allowed post" if self.server.server_port == 8080 else b"excluded post"
        self.send_response(200)
        self.send_header("Content-Length", str(len(response)))
        self.end_headers()
        self.wfile.write(response)

    def log_message(self, *_args: object) -> None:
        pass


class _Server(ThreadingHTTPServer):
    def __init__(self, port: int) -> None:
        super().__init__(("127.0.0.1", port), _Fixture)
        self.visits: list[str] = []
        self.posts: list[tuple[str, dict[str, str], bytes]] = []

    def __enter__(self):
        self.thread = threading.Thread(target=self.serve_forever, daemon=True)
        self.thread.start()
        return self

    def __exit__(self, *_args):
        self.shutdown()
        self.server_close()
        self.thread.join(timeout=5)


def _docker(*args: str) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(["docker", *args], capture_output=True, text=True, timeout=30)
    assert result.returncode == 0, result.stderr[-1000:]
    return result


async def test_path_scoped_gateway_curl_and_chromium_deny_sibling_instance(tmp_path):
    engagement = tmp_path / "engagement"
    engagement.mkdir()
    (engagement / "pentest.md").write_text(
        "# Synthetic scope\n```zero-scope\n" + json.dumps({
            "version": 2,
            "allow": [
                {"origin": ALLOWED, "path_prefix": "/instance/"},
                {"origin": "https://host.docker.internal:443", "path_prefix": "/instance/"},
            ],
            "exclude": [],
        }) + "\n```\n"
    )
    frozen = freeze_pentest_md(engagement, tmp_path / "scope")
    decisions: list[tuple[str, str, bool]] = []
    with ExitStack() as stack:
        target = stack.enter_context(_Server(8080))
        gateway = stack.enter_context(ScopeGateway(
            frozen,
            {
                Origin("http", "host.docker.internal", 8080):
                    GatewayEndpoint("127.0.0.1", 8080),
                Origin("https", "host.docker.internal", 443):
                    GatewayEndpoint("127.0.0.1", 8443),
            },
            observer=lambda method, target_url, accepted:
                decisions.append((method, target_url, accepted)),
        ))
        name = f"zero-native-path-{uuid.uuid4().hex[:8]}"
        _docker("run", "-d", "--rm", "--init", "--name", name,
                "--network", "none", "--read-only", "--cap-drop", "ALL",
                "--security-opt", "no-new-privileges", "--shm-size", "1g",
                "--tmpfs", "/tmp:rw,uid=10001,gid=10001,size=1g",
                "--tmpfs", "/home/zero-browser:rw,uid=10001,gid=10001,size=256m",
                "--entrypoint", "sh", IMAGE, "-c", "sleep 180")
        try:
            with DockerExecEgressRelay(name, gateway) as relay:
                proxy = f"http://127.0.0.1:{relay.port}"
                ok = _docker("exec", "--user", "10001:10001", name,
                             "curl", "-fsS", "--proxy", proxy, ALLOWED + "/instance/curl")
                assert ok.stdout == "allowed"
                redirect = _docker("exec", "--user", "10001:10001", name,
                                   "curl", "-sS", "--proxy", proxy, "-L",
                                   "-o", "/dev/null", "-w", "%{http_code}",
                                   ALLOWED + "/instance/redirect")
                assert redirect.stdout == "403"
                sibling = _docker("exec", "--user", "10001:10001", name,
                                  "curl", "-sS", "--proxy", proxy,
                                  "-o", "/dev/null", "-w", "%{http_code}",
                                  ALLOWED + "/other-instance/curl")
                assert sibling.stdout == "403"
                https = subprocess.run(
                    ["docker", "exec", "--user", "10001:10001", name,
                     "curl", "-sS", "--max-time", "5", "--proxy", proxy,
                     "https://host.docker.internal/instance/curl"],
                    capture_output=True, text=True, timeout=15,
                )
                assert https.returncode != 0
                params = StdioServerParameters(command="docker", args=[
                    "exec", "-i", "--user", "10001:10001", name,
                    "/opt/zero-browser/node_modules/.bin/playwright-mcp",
                    "--browser", "chromium", "--headless", "--sandbox", "--isolated",
                    "--ignore-roots", "--no-webmcp", "--proxy-server", proxy,
                ])
                async with stdio_client(params) as streams:
                    async with ClientSession(*streams) as browser:
                        await browser.initialize()
                        result = await browser.call_tool(
                            "browser_navigate", {"url": ALLOWED + "/instance/page"},
                        )
                        assert not result.isError
                        await browser.call_tool("browser_evaluate", {
                            "function": "() => new Promise(resolve => setTimeout(resolve, 800))",
                        })
                        await browser.call_tool("browser_navigate", {
                            "url": ALLOWED + "/other-instance/browser",
                        })
                denied = {(method, url) for method, url, accepted in decisions if not accepted}
                assert ("CONNECT", "host.docker.internal:443") in denied
                assert {ALLOWED + "/other-instance/redirected",
                        ALLOWED + "/other-instance/curl",
                        ALLOWED + "/other-instance/iframe",
                        ALLOWED + "/other-instance/javascript",
                        ALLOWED + "/other-instance/browser"} <= {url for _, url in denied}
                assert set(target.visits) == {"/instance/curl", "/instance/redirect",
                                              "/instance/page"}
                assert relay.error is None
        finally:
            _docker("rm", "-f", name)


async def test_baked_gateway_relay_curl_and_chromium_keep_exclusion_empty(tmp_path):
    engagement = tmp_path / "engagement"
    engagement.mkdir()
    (engagement / "pentest.md").write_text(BRIEF)
    frozen = freeze_pentest_md(engagement, tmp_path / "scope")
    decisions: list[tuple[str, str, bool]] = []
    with ExitStack() as stack:
        allowed = stack.enter_context(_Server(8080))
        excluded = stack.enter_context(_Server(9090))
        gateway = stack.enter_context(ScopeGateway(
            frozen,
            {Origin("http", "host.docker.internal", 8080): GatewayEndpoint("127.0.0.1", 8080)},
            observer=lambda method, target, accepted: decisions.append((method, target, accepted)),
        ))
        name = f"zero-native-egress-{uuid.uuid4().hex[:8]}"
        _docker("run", "-d", "--rm", "--init", "--name", name,
                "--network", "none", "--read-only", "--cap-drop", "ALL",
                "--security-opt", "no-new-privileges", "--shm-size", "1g",
                "--tmpfs", "/tmp:rw,uid=10001,gid=10001,size=1g",
                "--tmpfs", "/home/zero-browser:rw,uid=10001,gid=10001,size=256m",
                "--entrypoint", "sh", IMAGE, "-c", "sleep 180")
        try:
            with DockerExecEgressRelay(name, gateway) as relay:
                proxy = f"http://127.0.0.1:{relay.port}"
                ok = _docker("exec", "--user", "10001:10001", name,
                             "curl", "-fsS", "--proxy", proxy, ALLOWED + "/curl")
                assert ok.stdout == "allowed"
                posted = _docker(
                    "exec", "--user", "10001:10001", name,
                    "curl", "-fsS", "--proxy", proxy, "-X", "POST",
                    "-H", "Cookie: session=synthetic",
                    "-H", "Authorization: Bearer synthetic",
                    "-H", "Content-Type: application/json",
                    "--data-binary", '{"item":1}', ALLOWED + "/submit",
                )
                assert posted.stdout == "allowed post"
                path, headers, payload = allowed.posts[-1]
                headers = {key.lower(): value for key, value in headers.items()}
                assert (path, payload) == ("/submit", b'{"item":1}')
                assert headers["cookie"] == "session=synthetic"
                assert headers["authorization"] == "Bearer synthetic"
                assert headers["content-type"] == "application/json"
                denied_post_redirect = _docker(
                    "exec", "--user", "10001:10001", name,
                    "curl", "-sS", "--proxy", proxy, "-L", "--data-binary", "synthetic",
                    "-o", "/dev/null", "-w", "%{http_code}", ALLOWED + "/post-redirect",
                )
                assert denied_post_redirect.stdout == "403"
                denied = _docker("exec", "--user", "10001:10001", name,
                                 "curl", "-sS", "--proxy", proxy, "-L",
                                 "-o", "/dev/null", "-w", "%{http_code}", ALLOWED + "/redirect")
                assert denied.stdout == "403"
                _docker("exec", "--user", "10001:10001", name,
                        "python3", "-c", """
import socket,subprocess
for host in ('1.1.1.1','2001:db8::1','host.docker.internal'):
    try: socket.create_connection((host,9090),timeout=0.5)
    except OSError: pass
    else: raise AssertionError('direct target route')
r=subprocess.run(['curl','--noproxy','*','--max-time','2',
                  'http://host.docker.internal:9090/subprocess'],capture_output=True)
assert r.returncode != 0
""")
                info = json.loads(_docker("inspect", name).stdout)[0]
                assert info["HostConfig"]["NetworkMode"] == "none"
                assert info["HostConfig"]["CapDrop"] == ["ALL"]
                params = StdioServerParameters(command="docker", args=[
                    "exec", "-i", "--user", "10001:10001", name,
                    "/opt/zero-browser/node_modules/.bin/playwright-mcp",
                    "--browser", "chromium", "--headless", "--sandbox", "--isolated",
                    "--ignore-roots", "--no-webmcp", "--proxy-server", proxy,
                ])
                async with stdio_client(params) as streams:
                    async with ClientSession(*streams) as browser:
                        await browser.initialize()
                        result = await browser.call_tool("browser_navigate", {"url": ALLOWED + "/page"})
                        assert not result.isError
                        await browser.call_tool("browser_evaluate", {
                            "function": "() => new Promise(resolve => setTimeout(resolve, 800))",
                        })
                        await browser.call_tool("browser_navigate", {"url": EXCLUDED + "/browser"})
                assert {"/curl", "/submit", "/post-redirect", "/redirect", "/page"} <= set(allowed.visits)
                denied_urls = {target for _method, target, accepted in decisions if not accepted}
                assert {EXCLUDED + "/post-redirected", EXCLUDED + "/redirected", EXCLUDED + "/iframe",
                        EXCLUDED + "/javascript", EXCLUDED + "/browser"} <= denied_urls
                assert excluded.visits == [] and excluded.posts == []
                assert relay.error is None
                for _ in range(30):
                    if not relay.sockets:
                        break
                    time.sleep(0.1)
                assert relay.sockets == {}
        finally:
            _docker("rm", "-f", name)
