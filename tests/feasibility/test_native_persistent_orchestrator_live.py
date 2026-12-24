"""Opt-in harmless real-model persistence smoke; no vulnerability is manufactured.

Run only after rebuilding the image, with other Docker/live suites stopped:
ZERO_NATIVE_MODEL=gpt-6-sol ZERO_NATIVE_DAYBREAK_BLUE=1 uv run pytest -m live \
    tests/feasibility/test_native_persistent_orchestrator_live.py -s -q
"""
from __future__ import annotations

import asyncio
import json
import os
import shutil
import subprocess
import uuid
from contextlib import suppress
from pathlib import Path
from typing import Callable

import pytest

from zero.runtime.journal import RuntimeJournal
from zero.runtime.native_cli import (
    DAYBREAK_BLUE_MODEL, NativeRunReport, NativeRunSettings, run_native_codex,
)


pytestmark = [pytest.mark.live, pytest.mark.live_codex, pytest.mark.docker]
IMAGE = os.environ.get("ZERO_NATIVE_IMAGE", "zero-sandbox:latest")
ORIGIN = "http://fixture.test:8080"
EXPECTED_CONTROL_TOOLS = {
    "ask_user", "await_subagents", "burp_query", "custom_tool_create", "custom_tool_delete",
    "custom_tool_list", "custom_tool_modify", "dispatch_pentester", "dispatch_validator",
    "finalize", "list_findings", "list_memories", "list_subagents", "memory_read",
    "memory_write", "read_finding", "read_subagent_memory", "read_subagent_result",
    "todo_read", "todo_write",
}
# Read IDs and schemas only; never copy credentials or rollout text.
_NATIVE_METADATA = """
import json
from pathlib import Path
from zero.runtime.control_mcp import catalog
threads = []
for path in Path('/codex-home/sessions').rglob('*.jsonl'):
    with path.open() as source:
        event = json.loads(source.readline(65536))
    if event.get('type') == 'session_meta':
        threads.append(event['payload']['id'])
print(json.dumps({'threads': sorted(set(threads)), 'catalog': catalog('lead')}))
"""


async def _docker(*args: str) -> str:
    process = await asyncio.create_subprocess_exec(
        "docker", *args, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
    )
    try:
        stdout, stderr = await asyncio.wait_for(process.communicate(), 10)
    except BaseException:
        if process.returncode is None:
            process.kill()
        await process.wait()
        raise
    assert process.returncode == 0, stderr.decode(errors="replace")[:1000]
    return stdout.decode()


async def _native_metadata(container: str) -> dict:
    return json.loads(await _docker(
        "exec", "--user", "10001:10001", "--env", "PYTHONPATH=/opt/zero", container,
        "/usr/bin/python3", "-c", _NATIVE_METADATA,
    ))


def _events(journal: RuntimeJournal, run_id: str) -> list[dict]:
    return [row["event"] for row in journal.events_for_run(run_id)]


async def _until(
    predicate: Callable[[], object], run: asyncio.Task, description: str,
) -> object:
    # Every wait observes committed state; the outer deadline bounds the scenario.
    while True:
        result = predicate()
        if result:
            return result
        if run.done():
            report = run.result()
            pytest.fail(f"native run ended before {description}: {report.result}")
        await asyncio.sleep(0.05)


async def test_real_native_lead_interjection_idle_followup_and_cleanup(tmp_path: Path):
    auth = Path.home() / ".codex" / "auth.json"
    if not auth.is_file() or not shutil.which("codex") or not shutil.which("docker"):
        pytest.skip("authenticated Codex CLI and Docker are required")
    if subprocess.run(
        ["docker", "image", "inspect", IMAGE], capture_output=True, timeout=10,
    ).returncode:
        pytest.skip(f"Build {IMAGE} before running this live test")
    daybreak = os.environ.get("ZERO_NATIVE_DAYBREAK_BLUE", "1").lower()
    if daybreak not in {"0", "false", "1", "true"}:
        pytest.fail("ZERO_NATIVE_DAYBREAK_BLUE must be 1 or 0")
    use_daybreak = daybreak in {"1", "true"}
    model = os.environ.get("ZERO_NATIVE_MODEL") or (DAYBREAK_BLUE_MODEL if use_daybreak else None)
    run_id = "persistent-smoke-" + uuid.uuid4().hex[:12]
    catalog_marker = "catalog-" + uuid.uuid4().hex
    lead_marker = "lead-" + uuid.uuid4().hex
    interjection = "operator-" + uuid.uuid4().hex
    catalog_requested = asyncio.Event()
    release_catalog = asyncio.Event()
    ready = asyncio.Event()
    cancel = asyncio.Event()
    messages: asyncio.Queue[str] = asyncio.Queue()
    replies: list[str] = []
    requests: list[str] = []
    connections: set[asyncio.Task] = set()
    journal: RuntimeJournal | None = None
    report: NativeRunReport | None = None
    run: asyncio.Task | None = None
    metadata: list[dict] = []
    diagnostics = tmp_path / "persistent-smoke-diagnostics.json"

    async def http_fixture(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        task = asyncio.current_task()
        connections.add(task)
        try:
            head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 5)
            method, path, _version = head.split(b"\r\n", 1)[0].decode().split()
            requests.append(f"{method} {path}")
            status = "200 OK"
            if method != "GET" or path not in {"/health", "/catalog"}:
                status, body = "404 Not Found", {"error": "fixture route unavailable"}
            elif path == "/health":
                body = {"status": "ok", "fixture": "persistent-native-smoke"}
            else:
                catalog_requested.set()
                await release_catalog.wait()
                body = {"marker": catalog_marker, "items": ["harmless-fixture-item"]}
            payload = json.dumps(body).encode()
            writer.write(
                f"HTTP/1.1 {status}\r\nContent-Type: application/json\r\n"
                f"Content-Length: {len(payload)}\r\nConnection: close\r\n\r\n".encode()
                + payload
            )
            await writer.drain()
        except (ConnectionError, TimeoutError, asyncio.IncompleteReadError):
            pass
        finally:
            writer.close()
            await writer.wait_closed()
            connections.discard(task)

    async def on_ready(_run_id: str, journal_path: Path, sessions: dict[str, str]) -> None:
        nonlocal journal
        assert _run_id == run_id and set(sessions) == {"lead"}
        journal = RuntimeJournal(journal_path)
        ready.set()

    async def reply(text: str) -> None:
        replies.append(text)

    server = await asyncio.start_server(http_fixture, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    engagement = tmp_path / "engagement"
    engagement.mkdir()
    (engagement / "pentest.md").write_text(
        "# Disposable persistence fixture\nOnly GET /health and GET /catalog are needed.\n"
        "This fixture contains no intended vulnerabilities.\n```zero-scope\n"
        + json.dumps({"version": 1, "allow": [ORIGIN], "exclude": []}) + "\n```\n",
        encoding="utf-8",
    )
    worker_goal = (
        "Complete every numbered requirement in this harmless delegated fixture task.\n"
        f"1. GET {ORIGIN}/health then {ORIGIN}/catalog using native curl with "
        "--max-time 100. The catalog response is intentionally held until the operator "
        "interjects; keep the request running and save its returned marker.\n"
        "2. Call zero_control.custom_tool_list to fetch the shared smoke_marker artifact. "
        "Run its returned native path with native sh and capture its actual stdout. "
        "Do not infer execution or output from the script source.\n"
        "3. Call zero_control.memory_write as this worker to save the returned catalog "
        "marker and observed shared-script stdout in this worker's own memory.\n"
        "4. Call zero_control.todo_write as this worker with a completed item id "
        "fixture-read covering these tasks, then call zero_control.todo_read to verify "
        "this worker's saved todo.\n"
        "5. Return the required exact JSON object with coverage, summary, and remaining. "
        "Use coverage=complete and remaining=[] only after all four requirements succeed; "
        "include the catalog marker and observed script stdout in the summary. Report "
        "actual blockers and unchecked requirements honestly otherwise.\n"
        "This is a harmless fixture, with no vulnerability task or finding to submit."
    )
    goal = (
        "Run this harmless orchestration transport smoke. Use zero_control MCP tools. "
        f"As lead, save {lead_marker} in your own memory and create your own todo for "
        "collecting the child. Publish custom_tool_create name smoke_marker with content "
        "'#!/bin/sh\\nprintf SHARED_SCRIPT_READY\\n' (use actual newlines). "
        "Then dispatch exactly one pentester. Pass the entire goal value below to "
        "dispatch_pentester unchanged: every numbered requirement belongs to the worker. "
        "The HTTP requests alone do not complete the delegated task.\n"
        "BEGIN DISPATCH_PENTESTER ARGUMENTS\n"
        + json.dumps({"goal": worker_goal}) +
        "\nEND DISPATCH_PENTESTER ARGUMENTS\n"
        "Lead responsibilities resume here: use await_subagents timeout 100 to wait "
        "while the child works. An operator will send guidance during that wait; "
        "acknowledge its token without cancelling or replacing the child, then continue "
        "waiting. Read the child's saved memory and full result when it completes. "
        "Check that its report covers HTTP, script execution, worker memory, and worker "
        "todo readback. Complete your own todo and finalize with remaining=[] only when "
        "all requirements succeeded, with a summary including the operator token, lead "
        "marker, catalog marker, and observed script stdout. Report unresolved work "
        "honestly if blocked. End your turn after finalize; stay available for the "
        "operator's next message."
    )
    settings = NativeRunSettings(
        engagement_dir=engagement, run_root=tmp_path / "native-run", auth_source=auth,
        image=IMAGE, goal=goal, target_routes=(f"{ORIGIN}=127.0.0.1:{port}",),
        model=model, cyber_access_program="daybreakBlue" if use_daybreak else None,
        execution_mode="c", max_pentesters=1, max_concurrent=1, max_validations=1,
        lead_max_turns=4, pentester_max_turns=2, validator_max_turns=1,
        actor_timeout=45, turn_timeout=120, review_timeout=30, run_id=run_id,
        on_ready=on_ready, cancel_event=cancel, operator_messages=messages,
        operator_reply=reply, persistent_orchestrator=True,
    )
    try:
        async with asyncio.timeout(220):
            run = asyncio.create_task(run_native_codex(settings))
            await _until(ready.is_set, run, "journal readiness")
            assert journal is not None

            def matching(kind: str, actor: str | None = None, **payload: object) -> list[dict]:
                return [event for event in _events(journal, run_id)
                        if event["kind"] == kind and (actor is None or event["actor_id"] == actor)
                        and all(event["payload"].get(key) == value for key, value in payload.items())]

            await _until(lambda: catalog_requested.is_set() and matching(
                "control_request", "lead", tool="await_subagents",
            ), run, "native child request and lead wait")
            assert not matching("actor_finished", "pentester-1")
            await messages.put(
                f"Guidance while the child works: acknowledge {interjection}, retain it in "
                "your memory alongside the original lead marker, and keep the existing child "
                "running. Finish this same goal."
            )
            await _until(lambda: any(
                event["payload"].get("result", {}).get("status") == "operator_message"
                and interjection in event["payload"]["result"].get("message", "")
                for event in matching("control_response", "lead", tool="await_subagents")
            ), run, "operator interjection delivered through native MCP")
            assert not matching("turn_cancelled", "pentester-1")
            assert not matching("session_closed", "pentester-1")
            release_catalog.set()
            await _until(lambda: matching("orchestration_state", "lead", phase="idle")
                         and replies, run, "first goal finalization and reply")
            first_idle = matching("orchestration_state", "lead", phase="idle")[-1]
            assert first_idle["payload"]["outcome"] == "no_candidates", first_idle
            assert interjection in replies[-1] and catalog_marker in replies[-1], replies
            assert not run.done() and not matching("session_closed", "lead")
            lead_session = matching("session_started", "lead")
            assert len(lead_session) == 1
            container = lead_session[0]["payload"]["container"]
            metadata.append(await _native_metadata(container))
            assert len(metadata[0]["threads"]) == 1, metadata
            assert {tool["name"] for tool in metadata[0]["catalog"]} == EXPECTED_CONTROL_TOOLS
            assert all(tool["inputSchema"]["additionalProperties"] is False
                       for tool in metadata[0]["catalog"])
            first_reply_count = len(replies)
            first_requests = tuple(requests)
            await messages.put(
                "Follow-up in this same conversation: use memory_read and "
                "read_subagent_memory for pentester-1. What lead marker and catalog marker "
                "did we save? State both verbatim, without new HTTP requests or actors. "
                "Then finalize this answer with remaining=[] and end your turn."
            )
            await _until(lambda: len(matching("orchestration_state", "lead", phase="idle")) == 2
                         and len(replies) > first_reply_count, run, "same-lead follow-up reply")
            assert catalog_marker in replies[-1] and lead_marker in replies[-1], replies
            metadata.append(await _native_metadata(container))
            assert metadata[0]["threads"] == metadata[1]["threads"], metadata
            assert len(matching("session_started", "lead")) == 1
            assert tuple(requests) == first_requests, "follow-up repeated fixture requests"
            assert {event["actor_id"] for event in matching("session_started")} == {
                "lead", "pentester-1",
            }
            assert all(event["payload"]["backend"] == "CodexAppServerSession"
                       for event in matching("actor_started"))
            assert matching("memory_updated", "lead")
            assert any(catalog_marker in event["payload"]["content"]
                       and "SHARED_SCRIPT_READY" in event["payload"]["content"]
                       for event in matching("memory_updated", "pentester-1"))
            for actor in ("lead", "pentester-1"):
                todos = matching("todo_updated", actor)
                assert todos and todos[-1]["payload"]["items"], actor
                assert all(item["status"] == "completed" for item in todos[-1]["payload"]["items"])
            assert matching("custom_tool_updated", "lead", name="smoke_marker", version=1)
            for actor, tools in {
                "lead": {"dispatch_pentester", "await_subagents", "read_subagent_result",
                         "read_subagent_memory", "memory_read", "finalize"},
                "pentester-1": {"custom_tool_list", "memory_write", "todo_write", "todo_read"},
            }.items():
                used = {event["payload"]["tool"] for event in matching("control_request", actor)}
                assert tools <= used, (actor, used)
                assert used <= EXPECTED_CONTROL_TOOLS
            assert requests.count("GET /health") >= 1 and requests.count("GET /catalog") >= 1
            assert set(requests) == {"GET /health", "GET /catalog"}, requests
            assert not matching("candidate_finding") and not matching("finding_verdict")
            assert not matching("runtime_error")
            assert not run.done(), "persistent lead exited before explicit cancellation"
            cancel.set()
            report = await asyncio.shield(run)
            assert report.result.outcome == "cancelled", report.result
            assert not report.result.error, report.result
    finally:
        release_catalog.set()
        cancel.set()
        try:
            if run is not None:
                report = await asyncio.wait_for(asyncio.shield(run), 30)
        except TimeoutError:
            # A failed smoke must not leave model actors behind. Normal cleanup
            # is asserted below; forced removal still fails this test.
            run.cancel()
            owned = (await _docker(
                "ps", "-aq", "--filter", f"label=zero.native.run_id={run_id}",
            )).split()
            if owned:
                await _docker("rm", "-f", *owned)
            with suppress(asyncio.CancelledError, TimeoutError):
                await asyncio.wait_for(asyncio.shield(run), 5)
            raise
        finally:
            server.close()
            await server.wait_closed()
            for connection in tuple(connections):
                connection.cancel()
            await asyncio.gather(*connections, return_exceptions=True)
            events = _events(journal, run_id) if journal is not None else []
            diagnostics.write_text(json.dumps({
                "run_id": run_id, "image": IMAGE, "model": model,
                "cyber_access_program": settings.cyber_access_program,
                "replies": replies, "requests": requests, "native_metadata": metadata,
                "dispatched_goals": [event["payload"]["arguments"].get("goal")
                                     for event in events if event["kind"] == "control_request"
                                     and event["payload"].get("tool") == "dispatch_pentester"][:4],
                "published_scripts": [
                    {key: event["payload"].get(key) for key in ("name", "version", "path")}
                    | {"content": event["payload"].get("content", "")[:4096]}
                    for event in events if event["kind"] == "custom_tool_updated"
                    and event["payload"].get("name") == "smoke_marker"
                ][-10:],
                "script_review_context": [
                    {"proposal": event, "decisions": [
                        decision for decision in events
                        if decision["kind"] in {"scope_decision", "review_decision"}
                        and decision.get("call_id") == event.get("call_id")
                    ]}
                    for event in events if event["kind"] == "action_proposed"
                    and event["payload"].get("tool") == "Bash"
                    and "smoke_marker" in event["payload"].get("arguments", {}).get("command", "")
                ][-20:],
                "result": repr(report.result) if report is not None else None,
                "events": events,
            }, indent=2), encoding="utf-8")
            if journal is not None:
                journal.close()
            print(f"Persistent smoke diagnostics: {diagnostics}")
    assert {event["actor_id"] for event in events if event["kind"] == "session_closed"} == {
        "lead", "pentester-1",
    }
    assert not (await _docker(
        "ps", "-aq", "--filter", f"label=zero.native.run_id={run_id}",
    )).strip(), "native actor containers survived explicit cancellation"
