"""No-token Kali candidate submission stays pending in host findings state."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import tomllib
from pathlib import Path
from typing import AsyncIterator

import pytest

from zero.container.native_egress import GatewayEndpoint
from zero.container.native_layout import prepare_native_layout
from zero.findings.store import FindingsStore
from zero.llm.agent_session import AgentEvent, AgentSession
from zero.runtime.frozen_scope import Origin
from zero.runtime.command_review import CommandValidatorAgent
from zero.runtime.finding_projector import NativeFindingProjector
from zero.runtime.journal import RuntimeJournal
from zero.runtime.native_codex_supervisor import NativeCodexSessionSupervisor
from zero.runtime.native_continuation import stage_prior_findings


IMAGE = os.environ.get("ZERO_NATIVE_IMAGE", "zero-sandbox:latest")
FAKE_CODEX = Path(__file__).parents[1] / "fixtures" / "fake_codex_native_session.py"


def _image_exists() -> bool:
    return (shutil.which("docker") is not None and subprocess.run(
        ["docker", "image", "inspect", IMAGE], capture_output=True,
    ).returncode == 0)


pytestmark = [
    pytest.mark.docker,
    pytest.mark.skipif(not _image_exists(),
                       reason=f"Build {IMAGE} to run native candidate submission"),
]


class _Reviewer(AgentSession):
    @property
    def actor_id(self) -> str:
        return "command-validator-candidate-fixture"

    async def stream_turn(self, _prompt: str, *, turn_id: str) -> AsyncIterator[AgentEvent]:
        yield AgentEvent("text_completed", self.actor_id, turn_id, "review", "thread",
                         payload={"item": {"text": (
                             '{"decision":"approve","reason":"synthetic local candidate"}'
                         )}})
        yield AgentEvent("turn_completed", self.actor_id, turn_id, "review", "thread")

    async def cancel_turn(self, _turn_id: str) -> None:
        pass

    async def aclose(self) -> None:
        pass


class _FakeCodexSupervisor(NativeCodexSessionSupervisor):
    def _container_args(self) -> list[str]:
        args = super()._container_args()
        position = args.index("-w")
        args[position:position] = [
            "--mount", f"type=bind,src={FAKE_CODEX},dst=/usr/local/bin/fake-codex,readonly",
        ]
        return args


async def test_native_mcp_candidate_is_journaled_then_pending_only(tmp_path: Path):
    engagement = tmp_path / "engagement"
    engagement.mkdir()
    (engagement / "pentest.md").write_text(
        "# Synthetic scope\n```zero-scope\n"
        '{"version":1,"allow":["http://host.docker.internal:8080"],"exclude":[]}\n'
        "```\n", encoding="utf-8",
    )
    layout = prepare_native_layout(engagement, tmp_path / "private-run")
    auth_source = tmp_path / "fake-host-auth.json"
    auth_source.write_text('{"synthetic":true}', encoding="utf-8")
    (tmp_path / "host-journal").mkdir(mode=0o700)
    prior = stage_prior_findings(tmp_path / "host-journal", [{
        "path": "confirmed/known.md", "content": "severity_hint: high\n",
    }])
    with RuntimeJournal(tmp_path / "host-journal" / "events.sqlite3") as journal:
        supervisor = _FakeCodexSupervisor(
            journal, layout, image=IMAGE,
            session_id="candidate-session", run_id="candidate-run", actor_id="lead",
            reviewer=CommandValidatorAgent(_Reviewer(), layout.scope),
            auth_source=auth_source,
            target_routes={Origin("http", "host.docker.internal", 8080):
                           GatewayEndpoint("127.0.0.1", 8080)},
            codex_binary="/usr/local/bin/fake-codex",
            prior_findings_dir=prior,
        )
        try:
            await supervisor.start(timeout=45)
            config = subprocess.run([
                "docker", "exec", "--user", "0:0", supervisor.name,
                "cat", "/codex-home/config.toml",
            ], capture_output=True, text=True, timeout=10)
            assert config.returncode == 0
            mcp = tomllib.loads(config.stdout)["mcp_servers"]["zero_findings"]
            assert mcp["command"] == "/usr/bin/python3"
            assert mcp["args"] == ["-m", "zero.runtime.finding_mcp"]
            assert mcp["env"] == {
                "PYTHONPATH": "/opt/zero",
                "ZERO_FINDING_SOCKET": "/tmp/zero-findings/candidate.sock",
                "ZERO_PRIOR_FINDINGS_DIR": "/prior-findings",
            }
            assert mcp["default_tools_approval_mode"] == "approve"
            isolated = subprocess.run([
                "docker", "exec", "--user", "10001:10001", supervisor.name,
                "/bin/sh", "-c", "test ! -e /work/.pentest/findings",
            ], capture_output=True, timeout=10)
            assert isolated.returncode == 0
            prior_read = subprocess.run([
                "docker", "exec", "--user", "10001:10001", supervisor.name,
                "python3", "-c", (
                    "from zero.runtime.finding_mcp import list_prior_findings, "
                    "read_prior_finding; "
                    "assert list_prior_findings()['files'][0]['path'] == 'confirmed/known.md'; "
                    "assert 'severity_hint: high' in "
                    "read_prior_finding('confirmed/known.md')['content']"
                ),
            ], capture_output=True, text=True, timeout=15)
            assert prior_read.returncode == 0, prior_read.stderr
            prior_write = subprocess.run([
                "docker", "exec", "--user", "10001:10001", supervisor.name,
                "/bin/sh", "-c", "echo changed > /prior-findings/confirmed/known.md",
            ], capture_output=True, timeout=15)
            assert prior_write.returncode != 0
            await supervisor.start_turn("submit candidate", turn_id="candidate-turn")
            finished = await supervisor.wait_turn("candidate-turn", timeout=45)
            assert finished["payload"]["status"] == "completed"
            response = json.loads((layout.work_dir / "submitted-candidate.json").read_text())
            assert response["status"] == "pending"
            off_turn = subprocess.run([
                "docker", "exec", "--user", "10001:10001", supervisor.name,
                "python3", "-c", (
                    "import json; from zero.runtime.finding_mcp import submit_candidate; "
                    "print(json.dumps(submit_candidate({"
                    "'title':'off-turn','summary':'off-turn','endpoint':'/x',"
                    "'evidence':'off-turn'})))"
                ),
            ], capture_output=True, text=True, timeout=15)
            assert off_turn.returncode == 0, off_turn.stderr
            assert "error" in json.loads(off_turn.stdout)
        finally:
            await supervisor.close()
        rows = journal.events_after("candidate-session")
        kinds = [row["event"]["kind"] for row in rows]
        assert kinds.index("action_proposed") < kinds.index("scope_decision")
        assert kinds.index("scope_decision") < kinds.index("review_decision")
        assert kinds.index("review_decision") < kinds.index("candidate_finding")
        assert kinds.index("candidate_finding") < kinds.index("actor_finished")
        candidate = next(row["event"] for row in rows
                         if row["event"]["kind"] == "candidate_finding")
        assert candidate["actor_id"] == "lead" and candidate["turn_id"] == "candidate-turn"
        assert candidate["event_id"] == response["candidate_event_id"]
        assert set(candidate["payload"]) == {"finding"}
        assert "verdict" not in candidate["payload"]["finding"]
        store = FindingsStore(engagement / ".pentest" / "findings")
        projected = NativeFindingProjector(
            journal, store, layout, session_id="candidate-session", run_id="candidate-run",
        ).project()
        assert len(projected.records) == 1
        assert projected.records[0].id == response["finding_id"]
        assert projected.records[0].validation is None
        assert len(store.all_records("pending")) == 1
        assert store.all_records("confirmed") == store.all_records("rejected") == []
