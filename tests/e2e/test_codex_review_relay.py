"""No-model Docker proof of the networkless Codex hook review relay."""
from __future__ import annotations

import asyncio
import json
import os
import shutil
import subprocess
import uuid
from pathlib import Path

import pytest

from zero.runtime.frozen_scope import freeze_pentest_md
from zero.runtime.command_review import (
    CommandReviewService,
    DockerExecReviewBridge,
    OperatorGuidance,
    ReviewAudit,
    ReviewVerdict,
)


pytestmark = pytest.mark.docker
IMAGE = os.environ.get("ZERO_REVIEW_TEST_IMAGE", "zero-sandbox:latest")
SOCKET = "/tmp/zero-review/review.sock"


class AllowReviewer:
    def __init__(self, scope):
        self.scope = scope
        self.calls = 0
        self.entered = asyncio.Event()
        self.cancelled = asyncio.Event()
        self.pause: asyncio.Event | None = None
        self.verdict = ReviewVerdict("approve", "synthetic in-scope review")

    async def review(self, _proposal, _assessment):
        self.calls += 1
        if self.pause is not None:
            self.entered.set()
            try:
                await self.pause.wait()
            except asyncio.CancelledError:
                self.cancelled.set()
                raise
        return self.verdict


async def _hook(container: str, scope_digest: str, tool: str, arguments: dict) -> dict:
    payload = {"hook_event_name": "PreToolUse", "tool_name": tool,
               "tool_input": arguments, "tool_use_id": uuid.uuid4().hex}
    proc = await asyncio.create_subprocess_exec(
        "docker", "exec", "-i", "--user", "10001:10001",
        "-e", f"ZERO_REVIEW_SOCKET={SOCKET}",
        "-e", "ZERO_REVIEW_SCOPE_SNAPSHOT=/scope/pentest.md",
        "-e", f"ZERO_REVIEW_SCOPE_DIGEST={scope_digest}",
        "-e", "ZERO_REVIEW_ACTOR_ID=pentester-1",
        container, "python3", "-m", "zero.runtime.codex_review_hook",
        stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    stdout, stderr = await asyncio.wait_for(
        proc.communicate(json.dumps(payload).encode()), 20,
    )
    assert proc.returncode == 0, stderr.decode()[:300]
    return json.loads(stdout)


async def test_networkless_docker_hook_relay_allows_reviews_and_denies_outage(tmp_path: Path):
    if not shutil.which("docker") or subprocess.run(
        ["docker", "image", "inspect", IMAGE], capture_output=True, check=False,
    ).returncode:
        pytest.skip(f"build {IMAGE} to run Docker review relay proof")
    engagement = tmp_path / "engagement"
    engagement.mkdir()
    (engagement / "pentest.md").write_text(
        "```zero-scope\n"
        '{"version":1,"allow":["http://allowed.test:8080"],'
        '"exclude":["http://excluded.test:9090"]}\n'
        "```\n", encoding="utf-8",
    )
    frozen = freeze_pentest_md(engagement, tmp_path / "private-snapshot")
    visible = tmp_path / "visible-scope"
    visible.mkdir(mode=0o755)
    (visible / "pentest.md").write_text(frozen.text, encoding="utf-8")
    (visible / "pentest.md").chmod(0o444)
    audit_dir = tmp_path / "host-review"
    audit_dir.mkdir(mode=0o700)
    reviewer = AllowReviewer(frozen)
    service = CommandReviewService(frozen, reviewer, ReviewAudit(audit_dir / "review.jsonl"))
    container = f"zero-review-probe-{uuid.uuid4().hex[:12]}"
    created = subprocess.run([
        "docker", "run", "-d", "--rm", "--name", container,
        "--network", "none", "--read-only", "--tmpfs", "/tmp:rw,nosuid,nodev,size=32m",
        "--mount", f"type=bind,src={visible},dst=/scope,readonly",
        "--entrypoint", "sleep", IMAGE, "120",
    ], capture_output=True, text=True, check=False)
    assert created.returncode == 0, created.stderr[:300]
    bridge = DockerExecReviewBridge(container, SOCKET, service)
    try:
        await bridge.start()
        allowed = await _hook(container, frozen.digest, "Bash", {
            "command": "curl http://allowed.test:8080/",
        })
        excluded = await _hook(container, frozen.digest,
                               "mcp__playwright__browser_navigate", {
                                   "url": "http://excluded.test:9090/",
                               })
        assert allowed["hookSpecificOutput"]["permissionDecision"] == "allow"
        assert excluded["hookSpecificOutput"]["permissionDecision"] == "deny"
        assert reviewer.calls == 1
        reviewer.pause = asyncio.Event()
        pending = asyncio.create_task(_hook(container, frozen.digest, "Bash", {
            "command": "pwd",
        }))
        await asyncio.wait_for(reviewer.entered.wait(), 10)
        busy = await _hook(container, frozen.digest, "apply_patch", {
            "patch": "*** Add File: /work/other.txt\n+harmless",
        })
        assert busy["hookSpecificOutput"]["permissionDecision"] == "deny"
        assert "review busy" in busy["hookSpecificOutput"]["permissionDecisionReason"]
        reviewer.pause.set()
        assert (await pending)["hookSpecificOutput"]["permissionDecision"] == "allow"
        assert reviewer.calls == 2

        # A cancelled hook resets its client socket after the host has received
        # the proposal. The relay must keep serving later actions.
        reviewer.entered = asyncio.Event()
        reviewer.pause = asyncio.Event()
        cancelled = {"actor_id": "pentester-1", "call_id": uuid.uuid4().hex,
                     "provider": "codex", "tool": "Bash", "arguments": {"command": "pwd"},
                     "cwd": "/work", "scope_digest": frozen.digest}
        reset_client = (
            "import socket,struct,sys; "
            "s=socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); "
            "s.sendall(sys.argv[2].encode()+b'\\n'); "
            "sys.stdin.buffer.read(1); "
            "s.setsockopt(socket.SOL_SOCKET,socket.SO_LINGER,struct.pack('ii',1,0)); "
            "s.close()"
        )
        proc = await asyncio.create_subprocess_exec(
            "docker", "exec", "-i", "--user", "10001:10001", container,
            "python3", "-c", reset_client, SOCKET, json.dumps(cancelled),
            stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.PIPE,
        )
        await asyncio.wait_for(reviewer.entered.wait(), 10)
        assert proc.stdin is not None
        proc.stdin.write(b"x")
        await proc.stdin.drain()
        _, reset_error = await asyncio.wait_for(proc.communicate(), 10)
        assert proc.returncode == 0, reset_error.decode()[:300]
        await asyncio.wait_for(reviewer.cancelled.wait(), 10)
        reviewer.pause = None
        await asyncio.sleep(0.2)
        later = await _hook(container, frozen.digest, "Bash", {"command": "pwd"})
        assert later["hookSpecificOutput"]["permissionDecision"] == "allow"
        assert reviewer.calls == 4
        guidance = "Use a read-only request instead.\n" + "Keep this operator detail. " * 80

        async def operator(_proposal, _verdict):
            return OperatorGuidance(guidance)

        service.operator = operator
        reviewer.verdict = ReviewVerdict("ask_user", "ambiguous destination")
        guided = (await _hook(container, frozen.digest, "Bash", {
            "command": "curl http://allowed.test:bad/",
        }))["hookSpecificOutput"]
        assert guided["permissionDecision"] == "deny"
        assert guided["permissionDecisionReason"] == "operator guidance: " + guidance
        await bridge.aclose()
        unavailable = await _hook(container, frozen.digest, "apply_patch", {
            "patch": "*** Add File: /work/note.txt\n+harmless",
        })
        assert unavailable["hookSpecificOutput"]["permissionDecision"] == "deny"
        rows = [json.loads(line) for line in (audit_dir / "review.jsonl").read_text().splitlines()]
        assert [row["decision"] for row in rows if row["kind"] == "decision"] == [
            "approve", "reject", "approve", "approve", "reject",
        ]
    finally:
        await bridge.aclose()
        subprocess.run(["docker", "rm", "-f", container], capture_output=True, check=False)
