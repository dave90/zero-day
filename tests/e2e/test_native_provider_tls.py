"""Networkless Kali reaches a provider only through the inspected TLS gateway."""
from __future__ import annotations

import os
import shutil
import subprocess
import uuid
from contextlib import ExitStack

import pytest

from tests.unit.test_native_https_gateway import _fixture_certificate
from tests.unit.test_native_provider_tls import PROVIDER, _Server
from zero.container.native_egress import DockerExecEgressRelay, GatewayEndpoint, ScopeGateway
from zero.orchestrator.frozen_scope import Origin, freeze_pentest_md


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
    result = subprocess.run(["docker", *args], input=input_bytes,
                            capture_output=True, timeout=45)
    assert result.returncode == 0, result.stderr[-1000:]
    return result


def test_kali_curl_provider_tls_is_inspected_and_canonicalized(tmp_path):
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
            observer=lambda method, origin, allowed: decisions.append((method, origin, allowed)),
            upstream_tls_context=upstream_context,
        ))
        assert gateway.tls_authority is not None
        assert gateway.target_tls is None
        name = f"zero-native-provider-{uuid.uuid4().hex[:8]}"
        _docker(
            "run", "-d", "--rm", "--init", "--name", name,
            "--network", "none", "--read-only", "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges",
            "--tmpfs", "/tmp:rw,uid=0,gid=0,mode=1777,size=64m",
            "--entrypoint", "sh", IMAGE, "-c", "sleep 90",
        )
        try:
            _docker("exec", "-i", "--user", "0:0", name, "sh", "-c",
                    "cat > /tmp/zero-provider-ca.pem && chmod 644 /tmp/zero-provider-ca.pem",
                    input_bytes=gateway.tls_authority.ca_pem)
            with DockerExecEgressRelay(name, gateway) as relay:
                proxy = f"http://127.0.0.1:{relay.port}"
                allowed = _docker(
                    "exec", "--user", "10001:10001", name,
                    "curl", "--noproxy", "", "--cacert", "/tmp/zero-provider-ca.pem",
                    "--proxy", proxy, "--fail-with-body", "--max-time", "10",
                    PROVIDER.url + "/curl",
                )
                assert b"provider fixture" in allowed.stdout
                wrong = subprocess.run([
                    "docker", "exec", "--user", "10001:10001", name,
                    "curl", "--noproxy", "", "--cacert", "/tmp/zero-provider-ca.pem",
                    "--proxy", proxy, "-sS", "--max-time", "10",
                    "https://excluded.test:443/curl",
                ], capture_output=True, timeout=20)
                assert wrong.returncode == 7
                assert server.visits == [("/curl", "provider.test:443")]
                assert ("GET", PROVIDER.url, True) in decisions
                assert ("CONNECT", "excluded.test:443", False) in decisions
                assert relay.error is None
        finally:
            _docker("rm", "-f", name)
