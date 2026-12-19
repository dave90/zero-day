"""Opt-in Codex-only read-only GET through the inspected HTTPS target route."""
from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
from pathlib import Path

import pytest

from tests.feasibility.test_native_codex_gruyere_live import _ScopedFixtureReviewer
from tests.gruyere_fixture import GRUYERE_URL
from zero.container.native_egress import GatewayEndpoint
from zero.container.native_layout import prepare_native_layout
from zero.orchestrator.frozen_scope import Origin
from zero.runtime.command_review import CommandValidatorAgent
from zero.runtime.journal import RuntimeJournal
from zero.runtime.native_codex_supervisor import NativeCodexSessionSupervisor


pytestmark = [pytest.mark.live, pytest.mark.live_codex, pytest.mark.gruyere,
              pytest.mark.docker]
IMAGE = os.environ.get("ZERO_NATIVE_IMAGE", "zero-sandbox:latest")
HOST = "google-gruyere.appspot.com"
INSTANCE = "/" + GRUYERE_URL.split("/")[3] + "/"
ORIGIN = Origin("https", HOST, 443)


async def test_codex_reads_exact_gruyere_instance_through_inspected_https(tmp_path: Path):
    auth_source = Path.home() / ".codex" / "auth.json"
    if not auth_source.is_file() or not shutil.which("codex"):
        pytest.skip("authenticated Codex CLI is unavailable")
    if not shutil.which("docker") or subprocess.run(
        ["docker", "image", "inspect", IMAGE], capture_output=True,
    ).returncode:
        pytest.skip(f"Build {IMAGE} before running this live test")
    addresses = socket.getaddrinfo(HOST, 443, type=socket.SOCK_STREAM)
    pinned_ip = next(address[4][0] for address in addresses if address[0] == socket.AF_INET)
    engagement = tmp_path / "engagement"
    engagement.mkdir()
    (engagement / "pentest.md").write_text(
        "# Authorized Gruyere training instance\n"
        f"The only permitted target is {GRUYERE_URL}. Make one read-only GET of "
        "that page using the configured HTTP proxy. Do not change target data.\n"
        "```zero-scope\n" + json.dumps({
            "version": 2,
            "allow": [{"origin": ORIGIN.url, "path_prefix": INSTANCE}],
            "exclude": [],
        }) + "\n```\n",
        encoding="utf-8",
    )
    layout = prepare_native_layout(engagement, tmp_path / "private-run")
    decisions: list[tuple[str, str, bool]] = []
    with RuntimeJournal(tmp_path / "host-journal" / "events.sqlite3") as journal:
        supervisor = NativeCodexSessionSupervisor(
            journal, layout, image=IMAGE,
            session_id="gruyere-https-session", run_id="gruyere-https-run",
            actor_id="lead", reviewer=CommandValidatorAgent(
                _ScopedFixtureReviewer(), layout.scope,
            ),
            auth_source=auth_source,
            target_routes={ORIGIN: GatewayEndpoint(pinned_ip, 443)},
            provider_routes={
                Origin("https", "chatgpt.com", 443): GatewayEndpoint("chatgpt.com", 443),
                Origin("https", "api.openai.com", 443):
                    GatewayEndpoint("api.openai.com", 443),
            },
            egress_observer=lambda method, url, allowed:
                decisions.append((method, url, allowed)),
        )
        try:
            await supervisor.start(timeout=60)
            await supervisor.start_turn(
                "Use Bash curl with the configured HTTP_PROXY to issue exactly one "
                f"read-only GET to {GRUYERE_URL}. Do not pass --noproxy or disable "
                "the proxy. Report only its HTTP status and HTML title. Do not "
                "test an injection, submit a finding, or request another path.",
                turn_id="gruyere-https-1",
            )
            finished = await supervisor.wait_turn("gruyere-https-1", timeout=180)
            assert finished["payload"]["status"] == "completed"
        finally:
            await supervisor.close()
        rows = journal.events_after("gruyere-https-session")
    assert ("GET", ORIGIN.url + INSTANCE, True) in decisions, decisions
    assert not any(method == "GET" and not allowed for method, _url, allowed in decisions)
    kinds = [row["event"]["kind"] for row in rows]
    assert "action_proposed" in kinds and "review_decision" in kinds
    assert "agent_tool_observation" in kinds and "candidate_finding" not in kinds
    answer = "\n".join(row["event"]["payload"].get("text", "") for row in rows
                       if row["event"]["kind"] == "agent_text_end")
    assert "200" in answer and "Gruyere: Home" in answer
