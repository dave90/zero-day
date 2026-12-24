"""Real Kali MCP/socket/stdio state transport, without a model or target request."""
from __future__ import annotations

import json
from pathlib import Path

from zero.container.native_egress import GatewayEndpoint
from zero.container.native_layout import prepare_native_layout
from zero.runtime.command_review import CommandValidatorAgent
from zero.runtime.frozen_scope import Origin
from zero.runtime.journal import RuntimeJournal
from zero.runtime.native_control import NativeControlStore

from tests.e2e.test_native_candidate_submission import (
    IMAGE, _FakeCodexSupervisor, _Reviewer, pytestmark as _candidate_marks,
)


pytestmark = _candidate_marks


async def test_native_control_mcp_persists_state_and_publishes_native_scripts(tmp_path: Path):
    engagement = tmp_path / "engagement"
    engagement.mkdir()
    (engagement / "pentest.md").write_text(
        '# Fixture\n```zero-scope\n{"version":1,"allow":["http://host.docker.internal:8080"],'
        '"exclude":[]}\n```\n', encoding="utf-8",
    )
    layout = prepare_native_layout(engagement, tmp_path / "private-run")
    auth = tmp_path / "fake-auth.json"
    auth.write_text('{"synthetic":true}', encoding="utf-8")
    with RuntimeJournal(tmp_path / "host" / "journal.sqlite3") as journal:
        store = NativeControlStore(journal, run_id="control-run")
        calls = []

        async def handler(actor_id, tool, arguments, request_id):
            calls.append((actor_id, tool, request_id))
            return await store.call(actor_id, "pentester", tool, arguments)

        supervisor = _FakeCodexSupervisor(
            journal, layout, image=IMAGE, session_id="control-session", run_id="control-run",
            actor_id="pentester-1", role="pentester", control_handler=handler,
            custom_tools_dir=store.artifact_root,
            reviewer=CommandValidatorAgent(_Reviewer(), layout.scope), auth_source=auth,
            target_routes={Origin("http", "host.docker.internal", 8080):
                           GatewayEndpoint("127.0.0.1", 8080)},
            codex_binary="/usr/local/bin/fake-codex",
        )
        try:
            await supervisor.start(timeout=45)
            await supervisor.start_turn("exercise control", turn_id="control-turn")
            terminal = await supervisor.wait_turn("control-turn", timeout=90)
            assert terminal["payload"]["status"] == "completed"
            # The actor cannot mutate or replace host-published bytes.
            import asyncio
            published = store.artifact_root / "fixture/v1"
            original = published.read_bytes()
            for command in (
                "printf changed > /work/.zero-custom-tools/fixture/v1",
                "rm /work/.zero-custom-tools/fixture/v1",
                "mv /work/.zero-custom-tools /work/replaced-tools",
            ):
                mutation = await asyncio.create_subprocess_exec(
                    "docker", "exec", "--user", "10001:10001", supervisor.name,
                    "/bin/sh", "-c", command,
                    stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL,
                )
                assert await mutation.wait() != 0, command
                assert published.read_bytes() == original
            results = json.loads((layout.work_dir / "control-results.json").read_text())
            assert results[1]["content"] == "durable Kali observation"
            assert results[2]["items"][0]["status"] == "completed"
            assert results[3]["version"] == 1 and results[4]["version"] == 2
            assert len(calls) == 6 and all(actor == "pentester-1" for actor, _, _ in calls)
            rows = journal.events_for_run("control-run")
            assert len([r for r in rows if r["event"]["kind"] == "control_request"]) == 6
            assert len([r for r in rows if r["event"]["kind"] == "control_response"]) == 6
            assert not any(r["event"]["kind"] == "finding_verdict" for r in rows)
            restored = NativeControlStore(journal, run_id="control-run")
            assert (await restored.call("pentester-1", "pentester", "memory_read", {}))["version"] == 1
        finally:
            await supervisor.close()


async def test_native_mcp_worker_report_corrects_invalid_data_in_same_turn(tmp_path: Path):
    from tests.e2e.test_native_candidate_submission import FAKE_CODEX

    # Keep the existing no-token provider handshake, replacing only this copy's
    # default turn action with an MCP conversation that submits coverage data.
    dialog = '''
def report_dialog():
    turn_id = "fake-provider-turn"
    notification("turn/started", {
        "threadId": "fake-thread", "turn": {"id": turn_id, "status": "inProgress"},
    })
    messages = [
        {"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {
            "name": "submit_worker_report", "arguments": {
                "coverage": "complete", "summary": {"bad": "object"}, "remaining": []}}},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {
            "name": "submit_worker_report", "arguments": {
                "coverage": "complete", "summary": "  Scoped work done  ", "remaining": [],
                "actor_id": "spoofed", "turn_id": "spoofed",
                "candidates": [{"verdict": "confirmed"}]}}},
    ]
    mcp = subprocess.run(
        ["python3", "-m", "zero.runtime.control_mcp"],
        input="".join(json.dumps(message) + "\\n" for message in messages),
        capture_output=True, text=True, timeout=30,
        env={**os.environ, "ZERO_CONTROL_ROLE": "pentester"},
    )
    assert mcp.returncode == 0, mcp.stderr
    replies = [json.loads(line) for line in mcp.stdout.splitlines()]
    validator = subprocess.run(
        ["python3", "-m", "zero.runtime.control_mcp"],
        input=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}) + "\\n",
        capture_output=True, text=True, timeout=15,
        env={**os.environ, "ZERO_CONTROL_ROLE": "finding_validator"},
    )
    assert validator.returncode == 0, validator.stderr
    Path("/work/worker-report-dialog.json").write_text(json.dumps({
        "replies": replies, "validator": json.loads(validator.stdout),
    }), encoding="utf-8")
    notification("turn/completed", {
        "threadId": "fake-thread", "turn": {"id": turn_id, "status": "completed"},
    })

'''
    source = FAKE_CODEX.read_text(encoding="utf-8")
    entry = "pending_cancel = False\nfor line in sys.stdin:"
    action = "            reviewed_action()\n"
    assert source.count(entry) == source.count(action) == 1
    provider = tmp_path / "report-fake-codex.py"
    provider.write_text(source.replace(entry, dialog + entry).replace(
        action, "            report_dialog()\n",
    ), encoding="utf-8")
    provider.chmod(0o755)

    class ReportSupervisor(_FakeCodexSupervisor):
        def _container_args(self):
            args = super()._container_args()
            mount = f"type=bind,src={FAKE_CODEX},dst=/usr/local/bin/fake-codex,readonly"
            args[args.index(mount)] = f"type=bind,src={provider},dst=/usr/local/bin/fake-codex,readonly"
            return args

    engagement = tmp_path / "engagement"
    engagement.mkdir()
    (engagement / "pentest.md").write_text(
        '# Fixture\n```zero-scope\n{"version":1,"allow":["http://host.docker.internal:8080"],'
        '"exclude":[]}\n```\n', encoding="utf-8",
    )
    layout = prepare_native_layout(engagement, tmp_path / "private-run")
    auth = tmp_path / "fake-auth.json"
    auth.write_text('{"synthetic":true}', encoding="utf-8")
    with RuntimeJournal(tmp_path / "host/journal.sqlite3") as journal:
        store = NativeControlStore(journal, run_id="worker-report-run")
        calls = []

        async def handler(actor_id, tool, arguments, request_id, *, turn_id):
            calls.append((actor_id, tool, request_id, turn_id))
            return await store.call(actor_id, "pentester", tool, arguments, turn_id=turn_id)

        supervisor = ReportSupervisor(
            journal, layout, image=IMAGE, session_id="worker-report-session",
            run_id="worker-report-run", actor_id="pentester-report", role="pentester",
            control_handler=handler, custom_tools_dir=store.artifact_root,
            reviewer=CommandValidatorAgent(_Reviewer(), layout.scope), auth_source=auth,
            target_routes={Origin("http", "host.docker.internal", 8080):
                           GatewayEndpoint("127.0.0.1", 8080)},
            codex_binary="/usr/local/bin/fake-codex",
        )
        try:
            await supervisor.start(timeout=45)
            await supervisor.start_turn("worker report fixture", turn_id="worker-report-turn")
            terminal = await supervisor.wait_turn("worker-report-turn", timeout=60)
            assert terminal["payload"]["status"] == "completed"
            dialog_result = json.loads((layout.work_dir / "worker-report-dialog.json").read_text())
            replies = dialog_result["replies"]
            assert "submit_worker_report" in {tool["name"] for tool in replies[0]["result"]["tools"]}
            assert "submit_worker_report" not in {
                tool["name"] for tool in dialog_result["validator"]["result"]["tools"]
            }
            invalid = json.loads(replies[1]["result"]["content"][0]["text"])
            assert replies[1]["result"]["isError"]
            assert invalid["status"] == "invalid" and invalid["recoverable"]
            assert invalid["errors"][0]["path"] == "summary"
            assert invalid["errors"][0]["code"] == "type"
            expected = {"coverage": "complete", "summary": "Scoped work done", "remaining": []}
            accepted = json.loads(replies[2]["result"]["content"][0]["text"])
            assert not replies[2]["result"]["isError"]
            assert accepted == {"status": "accepted", "report": expected}
            assert store.report_for("pentester-report", "worker-report-turn") == expected
            assert store.report_for("pentester-report", "another-turn") is None
            assert store.report_for("spoofed", "spoofed") is None
            assert len(calls) == 2
            assert all((actor, tool, turn) == (
                "pentester-report", "submit_worker_report", "worker-report-turn",
            ) for actor, tool, _, turn in calls)
            rows = journal.events_for_run("worker-report-run")
            requests = [row for row in rows if row["event"]["kind"] == "control_request"]
            assert len(requests) == 2
            assert requests[0]["event"]["payload"]["arguments"]["summary"] == {"bad": "object"}
            reports = [row for row in rows if row["event"]["kind"] == "worker_report_submitted"]
            finished = [row for row in rows if row["event"]["kind"] == "actor_finished"]
            assert len(reports) == len(finished) == 1
            assert reports[0]["position"] < finished[0]["position"]
            assert reports[0]["origin"] == "native_control"
            assert reports[0]["event"]["payload"] == expected
            assert reports[0]["event"]["actor_id"] == "pentester-report"
            assert reports[0]["event"]["turn_id"] == "worker-report-turn"
            assert len([row for row in rows if row["event"]["kind"] == "actor_started"]) == 1
            assert {row["event"]["actor_id"] for row in rows} == {"pentester-report"}
            assert not any(row["event"]["kind"] in {
                "action_proposed", "action_started", "action_result", "candidate_finding", "finding_verdict",
            } for row in rows)
        finally:
            await supervisor.close()
