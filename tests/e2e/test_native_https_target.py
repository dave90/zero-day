"""Real Kali curl and Chromium exercise the inspected HTTPS target lane."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import uuid
from contextlib import ExitStack

import pytest
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from tests.unit.test_native_https_gateway import ORIGIN, _fixture_certificate, _Server
from tests.e2e.test_native_codex_session import _FakeCodexSupervisor, _Reviewer
from zero.container.native_egress import DockerExecEgressRelay, GatewayEndpoint, ScopeGateway
from zero.container.native_layout import prepare_native_layout
from zero.orchestrator.frozen_scope import Origin, freeze_pentest_md
from zero.runtime.command_review import CommandValidatorAgent
from zero.runtime.journal import RuntimeJournal


IMAGE = os.environ.get("ZERO_NATIVE_IMAGE", "zero-sandbox:latest")


def _image_exists() -> bool:
    return shutil.which("docker") is not None and subprocess.run(
        ["docker", "image", "inspect", IMAGE], capture_output=True,
    ).returncode == 0


pytestmark = [pytest.mark.docker, pytest.mark.skipif(
    not _image_exists(),
    reason=f"{IMAGE} image not built — docker build -t {IMAGE} -f docker/Dockerfile .",
)]


def _docker(*args: str, input_bytes: bytes | None = None) -> subprocess.CompletedProcess[bytes]:
    result = subprocess.run(
        ["docker", *args], input=input_bytes, capture_output=True, timeout=45,
    )
    assert result.returncode == 0, result.stderr[-1000:]
    return result


async def test_kali_curl_and_chromium_enforce_https_target_path_and_vhost(tmp_path):
    cert, key, upstream_context = _fixture_certificate(tmp_path)
    engagement = tmp_path / "engagement"
    engagement.mkdir()
    (engagement / "pentest.md").write_text(
        "# Synthetic scope\n```zero-scope\n" + json.dumps({
            "version": 2,
            "allow": [{"origin": ORIGIN.url, "path_prefix": "/instance/"}],
            "exclude": [{"origin": ORIGIN.url, "path_prefix": "/instance/private/"}],
        }) + "\n```\n"
    )
    frozen = freeze_pentest_md(engagement, tmp_path / "scope")
    decisions: list[tuple[str, str, bool]] = []
    with ExitStack() as stack:
        target = stack.enter_context(_Server(cert, key))
        gateway = stack.enter_context(ScopeGateway(
            frozen, {ORIGIN: GatewayEndpoint("127.0.0.1", target.server_port)},
            observer=lambda method, target_url, allowed:
                decisions.append((method, target_url, allowed)),
            upstream_tls_context=upstream_context,
        ))
        name = f"zero-native-https-{uuid.uuid4().hex[:8]}"
        _docker(
            "run", "-d", "--rm", "--init", "--name", name,
            "--network", "none", "--read-only", "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges", "--shm-size", "1g",
            "--tmpfs", "/tmp:rw,uid=0,gid=0,mode=1777,size=1g",
            "--tmpfs", "/home/zero-browser:rw,uid=10001,gid=10001,size=256m",
            "--entrypoint", "sh", IMAGE, "-c", "sleep 180",
        )
        try:
            assert gateway.target_tls is not None
            _docker("exec", "-i", "--user", "0:0", name, "sh", "-c",
                    "cat > /tmp/zero-target-ca.pem && chmod 644 /tmp/zero-target-ca.pem",
                    input_bytes=gateway.target_tls.ca_pem)
            _docker("exec", "--user", "10001:10001", name, "sh", "-c",
                    "mkdir -p /home/zero-browser/.pki/nssdb && "
                    "certutil -N --empty-password -d sql:/home/zero-browser/.pki/nssdb && "
                    "certutil -A -d sql:/home/zero-browser/.pki/nssdb "
                    "-n zero-native-target-ca -t 'C,,' -i /tmp/zero-target-ca.pem")
            with DockerExecEgressRelay(name, gateway) as relay:
                proxy = f"http://127.0.0.1:{relay.port}"
                allowed = _docker(
                    "exec", "--user", "10001:10001", name,
                    "curl", "--noproxy", "", "--cacert", "/tmp/zero-target-ca.pem",
                    "--proxy", proxy, "--fail-with-body", "--max-time", "10",
                    ORIGIN.url + "/instance/curl",
                )
                assert b"allowed HTTPS fixture" in allowed.stdout
                for url in (ORIGIN.url + "/instance/private/secret",
                            ORIGIN.url + "/sibling/"):
                    denied = _docker(
                        "exec", "--user", "10001:10001", name,
                        "curl", "--noproxy", "", "--cacert", "/tmp/zero-target-ca.pem",
                        "--proxy", proxy, "-sS", "-o", "/dev/null",
                        "-w", "%{http_code}", "--max-time", "10", url,
                    )
                    assert denied.stdout == b"403"
                wrong_vhost = subprocess.run([
                    "docker", "exec", "--user", "10001:10001", name,
                    "curl", "--noproxy", "", "--cacert", "/tmp/zero-target-ca.pem",
                    "--proxy", proxy, "-sS", "--max-time", "10",
                    "https://excluded.test:443/instance/x",
                ], capture_output=True, timeout=20)
                assert wrong_vhost.returncode == 7
                redirect = subprocess.run([
                    "docker", "exec", "--user", "10001:10001", name,
                    "curl", "--noproxy", "", "--cacert", "/tmp/zero-target-ca.pem",
                    "--proxy", proxy, "-sS", "-L", "--max-time", "10",
                    ORIGIN.url + "/instance/redirect",
                ], capture_output=True, timeout=20)
                assert redirect.returncode == 7
                params = StdioServerParameters(command="docker", args=[
                    "exec", "-i", "--user", "10001:10001", "-e",
                    "HOME=/home/zero-browser", name,
                    "/opt/zero-browser/node_modules/.bin/playwright-mcp",
                    "--browser", "chromium", "--headless", "--sandbox", "--isolated",
                    "--ignore-roots", "--no-webmcp", "--proxy-server", proxy,
                ])
                async with stdio_client(params) as streams:
                    async with ClientSession(*streams) as browser:
                        await browser.initialize()
                        page = await browser.call_tool(
                            "browser_navigate", {"url": ORIGIN.url + "/instance/browser"},
                        )
                        assert not page.isError, page
                        excluded = await browser.call_tool(
                            "browser_navigate", {"url": ORIGIN.url + "/instance/private/page"},
                        )
                        assert not excluded.isError, excluded
                assert target.visits == [
                    ("/instance/curl", "allowed.test:443"),
                    ("/instance/redirect", "allowed.test:443"),
                    ("/instance/browser", "allowed.test:443"),
                ]
                assert ("CONNECT", "excluded.test:443", False) in decisions
                assert relay.error is None
        finally:
            _docker("rm", "-f", name)


async def test_native_supervisor_stages_target_ca_for_shell_and_browser(tmp_path, monkeypatch):
    cert, key, _upstream_context = _fixture_certificate(tmp_path)
    monkeypatch.setenv("SSL_CERT_FILE", cert)
    engagement = tmp_path / "engagement"
    engagement.mkdir()
    (engagement / "pentest.md").write_text(
        "# Synthetic scope\n```zero-scope\n" + json.dumps({
            "version": 2,
            "allow": [{"origin": ORIGIN.url, "path_prefix": "/instance/"}],
            "exclude": [],
        }) + "\n```\n"
    )
    layout = prepare_native_layout(engagement, tmp_path / "private-run")
    auth_source = tmp_path / "fake-auth.json"
    auth_source.write_text('{"synthetic":true}')
    with _Server(cert, key) as target:
        with RuntimeJournal(tmp_path / "host-journal" / "events.sqlite3") as journal:
            supervisor = _FakeCodexSupervisor(
                journal, layout, image=IMAGE, session_id="https-supervisor-session",
                run_id="https-supervisor-run", actor_id="lead",
                reviewer=CommandValidatorAgent(_Reviewer(), layout.scope),
                auth_source=auth_source,
                target_routes={ORIGIN: GatewayEndpoint("127.0.0.1", target.server_port)},
                codex_binary="/usr/local/bin/fake-codex",
            )
            try:
                await supervisor.start(timeout=45)
                assert "SSL_CERT_FILE=/tmp/zero-target-ca-bundle.pem" in supervisor._worker_args({})
                assert "NODE_EXTRA_CA_CERTS=/tmp/zero-target-ca.pem" in supervisor._worker_args({})
                trust = _docker("exec", "--user", "10001:10001", supervisor.name,
                                "certutil", "-L", "-d", "sql:/home/zero-browser/.pki/nssdb")
                assert b"zero-native-target-ca" in trust.stdout
                result = _docker(
                    "exec", "--user", "10001:10001", supervisor.name,
                    "curl", "--noproxy", "", "--proxy", "http://127.0.0.1:18080",
                    "--cacert", "/tmp/zero-target-ca-bundle.pem", "--fail-with-body",
                    ORIGIN.url + "/instance/supervisor",
                )
                assert b"allowed HTTPS fixture" in result.stdout
                assert target.visits == [("/instance/supervisor", "allowed.test:443")]
            finally:
                await supervisor.close()


async def test_kali_curl_ip_literal_https_omits_sni_but_keeps_ip_san(tmp_path):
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
        assert gateway.target_tls is not None
        name = f"zero-native-https-ip-{uuid.uuid4().hex[:8]}"
        _docker(
            "run", "-d", "--rm", "--init", "--name", name,
            "--network", "none", "--read-only", "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges",
            "--tmpfs", "/tmp:rw,uid=0,gid=0,mode=1777,size=64m",
            "--entrypoint", "sh", IMAGE, "-c", "sleep 60",
        )
        try:
            _docker("exec", "-i", "--user", "0:0", name, "sh", "-c",
                    "cat > /tmp/zero-target-ca.pem && chmod 644 /tmp/zero-target-ca.pem",
                    input_bytes=gateway.target_tls.ca_pem)
            with DockerExecEgressRelay(name, gateway) as relay:
                result = _docker(
                    "exec", "--user", "10001:10001", name,
                    "curl", "--noproxy", "", "--cacert", "/tmp/zero-target-ca.pem",
                    "--proxy", f"http://127.0.0.1:{relay.port}",
                    "--fail-with-body", "--max-time", "10", origin.url + "/ip",
                )
                assert b"allowed HTTPS fixture" in result.stdout
                assert target.visits == [("/ip", "127.0.0.1:443")]
        finally:
            _docker("rm", "-f", name)
