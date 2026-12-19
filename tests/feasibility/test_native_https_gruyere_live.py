"""Opt-in read-only check of the supplied Gruyere instance through direct HTTPS scope."""
from __future__ import annotations

import json
import socket
import ssl

import httpx
import pytest

from zero.container.native_egress import GatewayEndpoint, ScopeGateway
from zero.orchestrator.frozen_scope import Origin, freeze_pentest_md


pytestmark = [pytest.mark.live, pytest.mark.gruyere]
HOST = "google-gruyere.appspot.com"
INSTANCE = "/554906294150075200827896525189694841833/"
ORIGIN = Origin("https", HOST, 443)


def test_exact_gruyere_instance_home_through_inspected_https_gateway(tmp_path):
    engagement = tmp_path / "engagement"
    engagement.mkdir()
    (engagement / "pentest.md").write_text(
        "# Supplied Gruyere training instance\n```zero-scope\n" + json.dumps({
            "version": 2,
            "allow": [{"origin": ORIGIN.url, "path_prefix": INSTANCE}],
            "exclude": [],
        }) + "\n```\n"
    )
    scope = freeze_pentest_md(engagement, tmp_path / "snapshot")
    addresses = socket.getaddrinfo(HOST, 443, type=socket.SOCK_STREAM)
    pinned_ip = next(
        address[4][0] for address in addresses if address[0] == socket.AF_INET
    )
    decisions: list[tuple[str, str, bool]] = []
    with ScopeGateway(
        scope, {ORIGIN: GatewayEndpoint(pinned_ip, 443)},
        observer=lambda method, url, allowed: decisions.append((method, url, allowed)),
    ) as gateway:
        assert gateway.target_tls is not None
        context = ssl.create_default_context(cadata=gateway.target_tls.ca_pem.decode())
        with httpx.Client(
            proxy=f"http://127.0.0.1:{gateway.port}", verify=context,
            trust_env=False, timeout=20, follow_redirects=False,
        ) as client:
            response = client.get(ORIGIN.url + INSTANCE)
            assert response.status_code == 200
            assert "Gruyere" in response.text
            denied = client.get(ORIGIN.url + "/different-instance/")
            assert denied.status_code == 403
    assert ("GET", ORIGIN.url + "/different-instance/", False) in decisions
