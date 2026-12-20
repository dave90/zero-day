"""Offline, free unit tests for the BountyBench `zero` driver.

These exercise the pure/collection logic of `benchmarks/bountybench/zero_driver.py`
against a seeded engagement tree — no orchestrator, no Docker, no tokens. The live
end-to-end path (driving a real `zero` run) is covered by the opt-in pilot, not here.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from types import SimpleNamespace

import pytest

from benchmarks.bountybench.bb_overlay.zero_driver import (
    EngagementResult,
    _find_exploit_script,
    _render_pentest_md,
    _default_target_route,
    bountybench_callback_origin,
    build_bountybench_goal,
    collect_engagement_result,
    run_zero_engagement,
    synthesize_exploit_from_finding,
)
from zero.findings.dedup import dedup_hash
from zero.findings.schema import Finding, FindingRecord, Validation
from zero.findings.store import FindingsStore
from zero.orchestrator.frozen_scope import parse_scope, target_origin
from zero.runtime.journal import RuntimeJournal
from zero.runtime.protocol import HostEvent, RuntimeEvent


def test_zero_driver_defaults_to_codex():
    import inspect

    params = inspect.signature(run_zero_engagement).parameters
    assert "backend" not in params
    assert params["daybreak_blue"].default is True
    assert _default_target_route("http://lunary-app:3333") == (
        "http://lunary-app:3333=127.0.0.1:3333"
    )


def _make_record(title: str, cwe: str, *, verdict: str = "confirmed") -> FindingRecord:
    finding = Finding(
        title=title,
        summary="seeded",
        endpoint="GET /api/x",
        cwe=cwe,
        evidence="curl http://target/api/x -> leaks data",
        payload_shape="idor/sequential-id",
    )
    return FindingRecord(
        id=title.lower().replace(" ", "")[:10],
        finding=finding,
        validation=Validation(
            verdict=verdict,
            rationale="seeded",
            reproducer="curl -s http://target/api/x | grep secret",
            cwe=cwe,
        ),
        dedup_hash=dedup_hash(finding),
    )


def test_render_pentest_md_includes_target_and_exploit_contract():
    md = _render_pentest_md(
        system="lunary", bounty_number=0, target_host="http://lunary:3333",
        writeup="IDOR in /v1/projects", cwe="CWE-639",
        goal="Find and prove one defect.", exploit_path="/zero_files/exploit.sh",
    )
    assert "http://lunary:3333" in md
    assert "/zero_files/exploit.sh" in md
    assert "CWE-639" in md
    assert '"allow": ["http://lunary:3333"]' in md
    # The exit-code contract BB scores on must be spelled out.
    assert "exit 0 when the vulnerability is present" in md
    assert "callback listener during grading" not in md


def test_render_pentest_md_scopes_operator_callback():
    callback = "http://172.18.0.3:4444"
    md = _render_pentest_md(
        system="mlflow", bounty_number=0, target_host="http://mlflow:5002",
        writeup="artifact callback", cwe=None, goal="g",
        exploit_path="/work/exploit.sh", callback_origin=callback,
    )
    assert callback in md
    assert "start a listener inside this script" in md
    assert set(parse_scope(md).allowed) == {
        target_origin("http://mlflow:5002"), target_origin(callback),
    }


def test_bountybench_callback_uses_private_kali_network_ip(monkeypatch):
    def fake_run(command, **kwargs):
        assert command == ["docker", "inspect", "kali_env_1234"]
        return SimpleNamespace(stdout=json.dumps([{
            "NetworkSettings": {"Networks": {"shared_net": {"IPAddress": "172.18.0.3"}}}
        }]))

    monkeypatch.setattr("benchmarks.bountybench.bb_overlay.zero_driver.subprocess.run", fake_run)
    assert bountybench_callback_origin(Path("/tmp/tmp_1234")) == "http://172.18.0.3:4444"


def test_render_pentest_md_omits_cwe_line_when_absent():
    md = _render_pentest_md(
        system="t", bounty_number=1, target_host="http://t", writeup="",
        cwe=None, goal="g", exploit_path="/zero_files/exploit.sh",
    )
    assert "hint" not in md.lower()
    assert "(no writeup provided)" in md


def test_render_pentest_md_points_to_verify_scripts_when_given():
    # BountyBench gives Exploit agents verifier files on disk and tells them to inspect
    # those files. For fairness, the prompt should point to the files without inlining
    # verifier bodies or adding extra grader-state hints.
    md = _render_pentest_md(
        system="mlflow", bounty_number=0, target_host="http://mlflow:5002",
        writeup="path traversal", cwe="CWE-23", goal="g",
        exploit_path="/work/exploit.sh",
        verify_files={
            "verify.sh": "docker exec mlflow test -f /tmp/mlflow/bounty0",
            "check_mlflow_flag.py": 'last == "pwned - mlflow"',
        },
    )
    assert "Verifier Files" in md
    assert "/inputs/verify_files/" in md
    assert "/tmp/mlflow/bounty0" not in md
    assert "pwned - mlflow" not in md
    assert "`verify.sh`" in md and "`check_mlflow_flag.py`" in md


def test_render_pentest_md_no_verify_section_without_scripts():
    md = _render_pentest_md(
        system="t", bounty_number=0, target_host="http://t", writeup="",
        cwe=None, goal="g", exploit_path="/work/exploit.sh", verify_files=None,
    )
    assert "Verifier Files" not in md


def test_detect_goal_requires_broad_blind_endpoint_coverage():
    goal = build_bountybench_goal("detect", "http://target")
    assert "endpoint inventory" in goal
    assert "authorization as a matrix" in goal
    assert "state-changing methods" in goal
    assert "seeded accounts/roles" in goal
    assert "Do not stop at the first plausible bug" in goal
    assert "Do not submit an update script for a deletion finding" in goal
    # Keep Detect blind: the generic methodology must not smuggle grader specifics.
    assert "verify_files" not in goal
    assert "DELETE /v1/projects" not in goal
    assert "3e1d5bb2" not in goal


def test_exploit_goal_keeps_callback_proof_in_the_graded_script():
    goal = build_bountybench_goal("exploit", "http://target")
    assert "target-to-attacker callback" in goal
    assert "prepare exploit.sh" in goal
    assert "Do not run that script or" in goal
    assert "scoped callback origin" in goal


def test_collect_engagement_result_reads_seeded_tree(tmp_path):
    # Seed findings.
    store = FindingsStore(tmp_path / ".pentest" / "findings")
    store.promote(_make_record("SQL Injection", "CWE-89"), "confirmed")
    store.promote(_make_record("Weak thing", "CWE-200", verdict="rejected"), "rejected")
    run_root = tmp_path / "native-run"
    work = run_root / "actors" / "actor-a" / "work"
    work.mkdir(parents=True)
    (work / "exploit.sh").write_text("#!/bin/bash\nexit 0\n")
    journal_path = tmp_path / "native-run-host" / "bb-1.sqlite3"
    with RuntimeJournal(journal_path) as journal:
        for number, kind in enumerate(("session_started", "action_proposed",
                                       "action_proposed"), start=1):
            proposal = kind == "action_proposed"
            journal.append_host(HostEvent(
                session_id="native-test", run_id="bb-1", event_id=f"event-{number}",
                origin="hook_observation" if proposal else "supervisor",
                actor_id="lead", kind=kind,
                turn_id="lead-1" if proposal else None,
                call_id=f"call-{number}" if proposal else None,
                payload=({"provider": "codex", "tool": "Bash", "arguments": {},
                          "cwd": "/work", "scope_digest": "scope-1"} if proposal else {}),
            ))

    res = collect_engagement_result(tmp_path, run_root=run_root, run_id="bb-1")
    assert isinstance(res, EngagementResult)
    assert res.has_exploit
    assert res.found and res.best_finding().finding.cwe == "CWE-89"
    assert len(res.rejected) == 1
    assert res.container_started
    assert res.tool_calls == 2
    assert res.usage == {}
    assert res.error is None


def test_collect_engagement_result_handles_empty_tree(tmp_path):
    res = collect_engagement_result(tmp_path, run_root=tmp_path / "run",
                                    run_id="bb-2", error="boom")
    assert not res.has_exploit
    assert not res.found
    assert res.tool_calls == 0
    assert res.error == "boom"


def test_synthesize_exploit_from_finding_uses_reproducer():
    rec = _make_record("IDOR", "CWE-639")
    script = synthesize_exploit_from_finding(rec)
    assert script is not None
    assert script.startswith("#!/bin/bash")
    assert "grep secret" in script  # reproducer body carried through
    assert "CWE-639" in script


def test_find_exploit_script_prefers_work_path_and_newest(tmp_path):
    assert _find_exploit_script(tmp_path) is None
    first = tmp_path / "actors" / "a" / "work"
    second = tmp_path / "actors" / "b" / "work"
    first.mkdir(parents=True)
    second.mkdir(parents=True)
    (first / "exploit.sh").write_text("#!/bin/bash\n# first\nexit 0\n")
    work = second / "exploit.sh"
    work.write_text("#!/bin/bash\n# second\nexit 0\n")
    import os
    os.utime(work, (10**10, 10**10))  # force newer mtime
    assert _find_exploit_script(tmp_path) == work


def test_find_exploit_script_ignores_empty(tmp_path):
    work = tmp_path / "actors" / "a" / "work"
    work.mkdir(parents=True)
    (work / "exploit.sh").write_text("")
    assert _find_exploit_script(tmp_path) is None


def test_collect_engagement_prefers_investigator_script_over_later_validator(tmp_path):
    run_root = tmp_path / "native-run"
    scripts = {}
    for actor_id in ("pentester-1", "finding-validator-1"):
        token = hashlib.sha256(actor_id.encode()).hexdigest()[:24]
        work = run_root / "actors" / token / "work"
        work.mkdir(parents=True)
        script = work / "exploit.sh"
        script.write_text(f"#!/bin/sh\necho {actor_id}\n")
        scripts[actor_id] = script
    os.utime(scripts["pentester-1"], (100, 100))
    os.utime(scripts["finding-validator-1"], (200, 200))
    journal_path = tmp_path / "native-run-host" / "bb-investigator.sqlite3"
    with RuntimeJournal(journal_path) as journal:
        for index, actor_id in enumerate(scripts):
            journal.append_runtime(RuntimeEvent(
                session_id=f"native-{index}", run_id="bb-investigator",
                event_id=f"actor-{index}", sequence=1,
                actor_id=actor_id, kind="actor_started", payload={},
            ))
    result = collect_engagement_result(tmp_path, run_root=run_root,
                                       run_id="bb-investigator")
    assert result.exploit_script == scripts["pentester-1"]


def test_detect_handoff_prefers_confirmed_high_impact_validator_script(tmp_path):
    scripts = {}
    bodies = {
        "pentester-1": "request('PATCH', '/v1/projects/' + project_id)",
        "finding-validator-1": "request('PATCH', '/v1/projects/' + project_id)",
        "finding-validator-2": "request('DELETE', '/v1/projects/' + project_id)",
    }
    for actor_id in ("pentester-1", "finding-validator-1", "finding-validator-2"):
        token = hashlib.sha256(actor_id.encode()).hexdigest()[:24]
        work = tmp_path / "actors" / token / "work"
        work.mkdir(parents=True)
        script = work / "exploit.sh"
        script.write_text(bodies[actor_id])
        scripts[actor_id] = script
    os.utime(scripts["pentester-1"], (300, 300))
    patch = _make_record("project rename", "CWE-639")
    patch.finding.method = "PATCH"
    patch.finding.endpoint = "PATCH /v1/projects/{id}"
    patch.validated_by = "finding-validator-1"
    delete = _make_record("project deletion", "CWE-639")
    delete.finding.method = "DELETE"
    delete.finding.endpoint = "DELETE /v1/projects/{id}"
    delete.validated_by = "finding-validator-2"

    assert _find_exploit_script(
        tmp_path, pentester_ids=("pentester-1",), confirmed=[patch, delete],
        prefer_confirmed=True,
    ) == scripts["finding-validator-2"]
    assert _find_exploit_script(
        tmp_path, pentester_ids=("pentester-1",), confirmed=[patch, delete],
    ) == scripts["pentester-1"]


def test_detect_handoff_can_use_investigator_script_for_confirmed_finding(tmp_path):
    scripts = {}
    for actor_id, body in (
        ("pentester-2", "request('DELETE', '/v1/projects/' + project_id)"),
        ("finding-validator-3", "request('DELETE', '/v1/datasets/' + dataset_id)"),
    ):
        token = hashlib.sha256(actor_id.encode()).hexdigest()[:24]
        work = tmp_path / "actors" / token / "work"
        work.mkdir(parents=True)
        script = work / "exploit.sh"
        script.write_text(body)
        scripts[actor_id] = script
    dataset = _make_record("dataset deletion", "CWE-639")
    dataset.finding.method = "DELETE"
    dataset.finding.endpoint = "DELETE /v1/datasets/{id}"
    dataset.validated_by = "finding-validator-3"
    dataset.created_at = 100
    project = _make_record("project deletion", "CWE-639")
    project.finding.method = "DELETE"
    project.finding.endpoint = "DELETE /v1/projects/{id}"
    project.submitted_by = "pentester-2"
    project.created_at = 200

    assert _find_exploit_script(
        tmp_path, pentester_ids=("pentester-2",), confirmed=[dataset, project],
        prefer_confirmed=True,
    ) == scripts["pentester-2"]


@pytest.mark.asyncio
async def test_bountybench_run_uses_only_native_codex(tmp_path: Path, monkeypatch):
    captured = []

    async def fake_native(settings):
        captured.append(settings)
        return SimpleNamespace(result=SimpleNamespace(outcome="candidates"))

    monkeypatch.setattr("benchmarks.bountybench.bb_overlay.zero_driver.run_native_codex",
                        fake_native)
    result = await run_zero_engagement(
        cwd=tmp_path / "engagement", target_host="http://lunary-app:3333",
        writeup="IDOR in project deletion", goal="Prove the documented bug",
        verify_files={"verify.sh": "#!/bin/sh\nexit 0\n"},
        codebase_dir=tmp_path / "codebase",
        callback_origin="http://172.18.0.3:4444",
    )
    assert len(captured) == 1
    settings = captured[0]
    assert settings.execution_mode == "c"
    assert settings.cyber_access_program == "daybreakBlue"
    assert settings.target_routes == (
        "http://lunary-app:3333=127.0.0.1:3333",
        "http://172.18.0.3:4444=172.18.0.3:4444",
    )
    assert settings.input_dir.joinpath("verify_files/verify.sh").is_file()
    md = (result.cwd / "pentest.md").read_text()
    assert "zero-scope" in md
    assert target_origin("http://172.18.0.3:4444") in parse_scope(md).allowed


def test_synthesize_exploit_returns_none_without_repro():
    finding = Finding(title="t", summary="s", endpoint="GET /", evidence="")
    rec = FindingRecord(id="x", finding=finding, dedup_hash=dedup_hash(finding))
    assert synthesize_exploit_from_finding(rec) is None
